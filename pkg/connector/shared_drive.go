package connector

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"sync"

	v2 "github.com/conductorone/baton-sdk/pb/c1/connector/v2"
	"github.com/conductorone/baton-sdk/pkg/annotations"
	"github.com/conductorone/baton-sdk/pkg/pagination"
	sdkEntitlement "github.com/conductorone/baton-sdk/pkg/types/entitlement"
	sdkGrant "github.com/conductorone/baton-sdk/pkg/types/grant"
	sdkResource "github.com/conductorone/baton-sdk/pkg/types/resource"
	uhttp "github.com/conductorone/baton-sdk/pkg/uhttp"
	"github.com/grpc-ecosystem/go-grpc-middleware/logging/zap/ctxzap"
	"go.uber.org/zap"
	directoryAdmin "google.golang.org/api/admin/directory/v1"
	"google.golang.org/api/drive/v3"
	"google.golang.org/api/googleapi"
	"google.golang.org/grpc/codes"
)

// Shared drive entitlement roles (display names)
const (
	sharedDriveRoleManager        = "manager"
	sharedDriveRoleContentManager = "content manager"
	sharedDriveRoleContributor    = "contributor"
	sharedDriveRoleViewer         = "viewer"
)

// Google Drive API role names
const (
	googleDriveRoleOrganizer     = "organizer"
	googleDriveRoleFileOrganizer = "fileOrganizer"
	googleDriveRoleWriter        = "writer"
	googleDriveRoleReader        = "reader"
)

// sharedDriveRoles contains all available entitlement roles for shared drives
var sharedDriveRoles = []string{
	sharedDriveRoleManager,
	sharedDriveRoleContentManager,
	sharedDriveRoleContributor,
	sharedDriveRoleViewer,
}

// sharedDriveRoleDescriptions maps roles to their descriptions
var sharedDriveRoleDescriptions = map[string]string{
	sharedDriveRoleManager:        "Can manage members, settings, and all content",
	sharedDriveRoleContentManager: "Can add, remove, and organize content",
	sharedDriveRoleContributor:    "Can edit, create, and delete files",
	sharedDriveRoleViewer:         "Can view files only",
}

// sharedDriveRoleToGoogleRole maps our entitlement slugs to Google Drive API roles
var sharedDriveRoleToGoogleRole = map[string]string{
	sharedDriveRoleManager:        googleDriveRoleOrganizer,
	sharedDriveRoleContentManager: googleDriveRoleFileOrganizer,
	sharedDriveRoleContributor:    googleDriveRoleWriter,
	sharedDriveRoleViewer:         googleDriveRoleReader,
}

// googleRoleToSharedDriveRole maps Google Drive API roles to our entitlement slugs
var googleRoleToSharedDriveRole = map[string]string{
	googleDriveRoleOrganizer:     sharedDriveRoleManager,
	googleDriveRoleFileOrganizer: sharedDriveRoleContentManager,
	googleDriveRoleWriter:        sharedDriveRoleContributor,
	googleDriveRoleReader:        sharedDriveRoleViewer,
}

// idCache provides thread-safe caching for email to ID lookups
type idCache struct {
	mu    sync.Mutex
	cache map[string]string
}

func newIDCache() *idCache {
	return &idCache{
		cache: make(map[string]string),
	}
}

func (c *idCache) Get(key string) (string, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	val, ok := c.cache[key]
	return val, ok
}

func (c *idCache) Set(key, value string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.cache[key] = value
}

type sharedDriveResourceType struct {
	resourceType        *v2.ResourceType
	driveService        *drive.Service
	adminService        *directoryAdmin.Service
	provisioningService *drive.Service
	userIDCache         *idCache
	groupIDCache        *idCache
}

func (o *sharedDriveResourceType) ResourceType(_ context.Context) *v2.ResourceType {
	return o.resourceType
}

// List returns all shared drives with pagination
func (o *sharedDriveResourceType) List(ctx context.Context, resourceId *v2.ResourceId, pt *pagination.Token) ([]*v2.Resource, string, annotations.Annotations, error) {
	bag := &pagination.Bag{}
	err := bag.Unmarshal(pt.Token)
	if err != nil {
		return nil, "", nil, err
	}
	if bag.Current() == nil {
		bag.Push(pagination.PageState{
			ResourceTypeID: resourceTypeSharedDrive.Id,
		})
	}

	l := ctxzap.Extract(ctx)

	// List shared drives using domain admin access
	r := o.driveService.Drives.List().
		UseDomainAdminAccess(true).
		PageSize(100)

	if bag.PageToken() != "" {
		r = r.PageToken(bag.PageToken())
	}

	drives, err := r.Context(ctx).Do()
	if err != nil {
		return nil, "", nil, fmt.Errorf("google-workspace: cannot get shared drives: %w", err)
	}

	if len(drives.Drives) == 0 {
		l.Debug("no shared drives found", zap.String("pageToken", bag.PageToken()))
	} else {
		l.Debug("shared drives found", zap.Int("count", len(drives.Drives)), zap.String("pageToken", bag.PageToken()))
	}

	rv := make([]*v2.Resource, 0, len(drives.Drives))
	for _, d := range drives.Drives {
		if d.Id == "" {
			l.Error("google-workspace: shared drive had no id", zap.String("name", d.Name))
			continue
		}

		profile := sharedDriveProfile(d)
		traitOpts := []sdkResource.AppTraitOption{sdkResource.WithAppProfile(profile)}
		resourceOpts := []sdkResource.ResourceOption{
			sdkResource.WithAnnotation(&v2.V1Identifier{
				Id: d.Id,
			}),
			sdkResource.WithAnnotation(&v2.RawId{
				Id: d.Id,
			}),
		}

		driveResource, err := sdkResource.NewAppResource(d.Name, resourceTypeSharedDrive, d.Id, traitOpts, resourceOpts...)
		if err != nil {
			return nil, "", nil, err
		}
		rv = append(rv, driveResource)
	}

	nextPage, err := bag.NextToken(drives.NextPageToken)
	if err != nil {
		return nil, "", nil, err
	}

	return rv, nextPage, nil, nil
}

// Entitlements returns entitlements for each permission role on a shared drive
func (o *sharedDriveResourceType) Entitlements(ctx context.Context, resource *v2.Resource, _ *pagination.Token) ([]*v2.Entitlement, string, annotations.Annotations, error) {
	entitlements := make([]*v2.Entitlement, 0, len(sharedDriveRoles))

	for _, role := range sharedDriveRoles {
		var annos annotations.Annotations
		annos.Update(&v2.V1Identifier{
			Id: fmt.Sprintf("%s:%s", role, resource.Id.Resource),
		})

		entitlement := sdkEntitlement.NewAssignmentEntitlement(
			resource,
			role,
			sdkEntitlement.WithGrantableTo(resourceTypeUser, resourceTypeGroup),
		)
		entitlement.Description = fmt.Sprintf("%s - %s", resource.DisplayName, sharedDriveRoleDescriptions[role])
		entitlement.Annotations = annos
		entitlement.DisplayName = fmt.Sprintf("%s %s", resource.DisplayName, role)

		entitlements = append(entitlements, entitlement)
	}

	return entitlements, "", nil, nil
}

// Grants returns all grants (permissions) for a shared drive
func (o *sharedDriveResourceType) Grants(ctx context.Context, resource *v2.Resource, pt *pagination.Token) ([]*v2.Grant, string, annotations.Annotations, error) {
	bag := &pagination.Bag{}
	err := bag.Unmarshal(pt.Token)
	if err != nil {
		return nil, "", nil, err
	}

	if bag.Current() == nil {
		bag.Push(pagination.PageState{
			ResourceTypeID: resource.Id.ResourceType,
			ResourceID:     resource.Id.Resource,
		})
	}

	l := ctxzap.Extract(ctx)
	driveID := resource.Id.Resource

	// List permissions for this shared drive
	r := o.driveService.Permissions.List(driveID).
		UseDomainAdminAccess(true).
		SupportsAllDrives(true).
		Fields("permissions(id, emailAddress, role, type, domain), nextPageToken")

	if bag.PageToken() != "" {
		r = r.PageToken(bag.PageToken())
	}

	permissions, err := r.Context(ctx).Do()
	if err != nil {
		gerr := &googleapi.Error{}
		if errors.As(err, &gerr) {
			if gerr.Code == http.StatusNotFound {
				return nil, "", nil, uhttp.WrapErrors(codes.NotFound, fmt.Sprintf("no shared drive found with id %s", driveID))
			}
		}
		return nil, "", nil, fmt.Errorf("google-workspace: can't get permissions for shared drive %s: %w", driveID, err)
	}

	var rv []*v2.Grant
	for _, perm := range permissions.Permissions {
		grant, err := o.permissionToGrant(ctx, resource, perm)
		if err != nil {
			l.Warn("google-workspace: failed to convert permission to grant",
				zap.String("permission_id", perm.Id),
				zap.String("drive_id", driveID),
				zap.Error(err))
			continue
		}
		if grant != nil {
			rv = append(rv, grant)
		}
	}

	nextPage, err := bag.NextToken(permissions.NextPageToken)
	if err != nil {
		return nil, "", nil, err
	}

	return rv, nextPage, nil, nil
}

// permissionToGrant converts a Drive permission to a grant
func (o *sharedDriveResourceType) permissionToGrant(ctx context.Context, resource *v2.Resource, perm *drive.Permission) (*v2.Grant, error) {
	l := ctxzap.Extract(ctx)

	// Map Drive API role to our entitlement slug
	entitlementRole, ok := googleRoleToSharedDriveRole[perm.Role]
	if !ok {
		// Skip roles we don't recognize (e.g., commenter)
		l.Debug("google-workspace: skipping unrecognized role",
			zap.String("role", perm.Role),
			zap.String("permission_id", perm.Id))
		return nil, nil
	}

	var principalID *v2.ResourceId

	switch perm.Type {
	case "user":
		// Look up user ID from email using Admin Directory API
		userID, lookupErr := o.lookupUserID(ctx, perm.EmailAddress)
		if lookupErr != nil {
			l.Debug("google-workspace: failed to lookup user ID, using email as ID",
				zap.String("email", perm.EmailAddress),
				zap.Error(lookupErr))
			// Fall back to using email as the ID
			userID = perm.EmailAddress
		}
		var err error
		principalID, err = sdkResource.NewResourceID(resourceTypeUser, userID)
		if err != nil {
			return nil, err
		}

	case "group":
		// Look up group ID from email using Admin Directory API
		groupID, lookupErr := o.lookupGroupID(ctx, perm.EmailAddress)
		if lookupErr != nil {
			l.Debug("google-workspace: failed to lookup group ID, using email as ID",
				zap.String("email", perm.EmailAddress),
				zap.Error(lookupErr))
			// Fall back to using email as the ID
			groupID = perm.EmailAddress
		}
		var err error
		principalID, err = sdkResource.NewResourceID(resourceTypeGroup, groupID)
		if err != nil {
			return nil, err
		}

	case "domain":
		// For domain-wide permissions, we don't create grants as they're not user/group specific
		l.Debug("google-workspace: skipping domain permission",
			zap.String("domain", perm.Domain),
			zap.String("role", entitlementRole))
		return nil, nil

	case "anyone":
		// Skip "anyone" permissions (publicly accessible)
		l.Debug("google-workspace: skipping 'anyone' permission",
			zap.String("role", entitlementRole))
		return nil, nil

	default:
		l.Warn("google-workspace: unknown permission type",
			zap.String("type", perm.Type),
			zap.String("permission_id", perm.Id))
		return nil, nil
	}

	v1Identifier := &v2.V1Identifier{
		Id: V1GrantID(fmt.Sprintf("%s:%s", entitlementRole, resource.Id.Resource), principalID.Resource),
	}

	// Store permission ID in annotation for revoke operations
	permissionAnnotation := &v2.ExternalLink{
		Url: fmt.Sprintf("permission:%s", perm.Id),
	}

	grant := sdkGrant.NewGrant(
		resource,
		entitlementRole,
		principalID,
		sdkGrant.WithAnnotation(v1Identifier),
		sdkGrant.WithAnnotation(permissionAnnotation),
	)

	return grant, nil
}

// lookupUserID looks up a user's ID by email using the Admin Directory API
func (o *sharedDriveResourceType) lookupUserID(ctx context.Context, email string) (string, error) {
	if o.adminService == nil {
		return "", fmt.Errorf("admin service not available")
	}

	// Check cache first
	if id, ok := o.userIDCache.Get(email); ok {
		return id, nil
	}

	user, err := o.adminService.Users.Get(email).Context(ctx).Do()
	if err != nil {
		return "", err
	}

	// Cache the result
	o.userIDCache.Set(email, user.Id)
	return user.Id, nil
}

// lookupGroupID looks up a group's ID by email using the Admin Directory API
func (o *sharedDriveResourceType) lookupGroupID(ctx context.Context, email string) (string, error) {
	if o.adminService == nil {
		return "", fmt.Errorf("admin service not available")
	}

	// Check cache first
	if id, ok := o.groupIDCache.Get(email); ok {
		return id, nil
	}

	group, err := o.adminService.Groups.Get(email).Context(ctx).Do()
	if err != nil {
		return "", err
	}

	// Cache the result
	o.groupIDCache.Set(email, group.Id)
	return group.Id, nil
}

// lookupUserEmail looks up a user's email by ID using the Admin Directory API
func (o *sharedDriveResourceType) lookupUserEmail(ctx context.Context, userID string) (string, error) {
	if o.adminService == nil {
		return "", fmt.Errorf("admin service not available")
	}

	user, err := o.adminService.Users.Get(userID).Context(ctx).Do()
	if err != nil {
		return "", err
	}

	return user.PrimaryEmail, nil
}

// lookupGroupEmail looks up a group's email by ID using the Admin Directory API
func (o *sharedDriveResourceType) lookupGroupEmail(ctx context.Context, groupID string) (string, error) {
	if o.adminService == nil {
		return "", fmt.Errorf("admin service not available")
	}

	group, err := o.adminService.Groups.Get(groupID).Context(ctx).Do()
	if err != nil {
		return "", err
	}

	return group.Email, nil
}

// Grant adds a permission to a shared drive
func (o *sharedDriveResourceType) Grant(ctx context.Context, principal *v2.Resource, entitlement *v2.Entitlement) ([]*v2.Grant, annotations.Annotations, error) {
	if o.provisioningService == nil {
		return nil, nil, fmt.Errorf("google-workspace: provisioning service not available for shared drives")
	}

	l := ctxzap.Extract(ctx)
	driveID := entitlement.Resource.Id.Resource
	entitlementRole := entitlement.Slug

	// Map our entitlement slug to Google Drive API role
	googleRole, ok := sharedDriveRoleToGoogleRole[entitlementRole]
	if !ok {
		return nil, nil, fmt.Errorf("google-workspace: unknown entitlement role %s", entitlementRole)
	}

	var permType string
	var email string
	var err error

	switch principal.Id.ResourceType {
	case resourceTypeUser.Id:
		permType = "user"
		email, err = o.lookupUserEmail(ctx, principal.Id.Resource)
		if err != nil {
			return nil, nil, fmt.Errorf("google-workspace: failed to lookup user email for %s: %w", principal.Id.Resource, err)
		}

	case resourceTypeGroup.Id:
		permType = "group"
		email, err = o.lookupGroupEmail(ctx, principal.Id.Resource)
		if err != nil {
			return nil, nil, fmt.Errorf("google-workspace: failed to lookup group email for %s: %w", principal.Id.Resource, err)
		}

	default:
		return nil, nil, fmt.Errorf("google-workspace: unsupported principal type %s for shared drive grant", principal.Id.ResourceType)
	}

	// Create the permission using Google API role
	perm := &drive.Permission{
		Type:         permType,
		EmailAddress: email,
		Role:         googleRole,
	}

	createdPerm, err := o.provisioningService.Permissions.Create(driveID, perm).
		UseDomainAdminAccess(true).
		SupportsAllDrives(true).
		SendNotificationEmail(false).
		Context(ctx).Do()

	if err != nil {
		gerr := &googleapi.Error{}
		if errors.As(err, &gerr) {
			// Handle conflict (permission already exists)
			if gerr.Code == http.StatusConflict {
				l.Info("google-workspace: permission already exists for shared drive",
					zap.String("drive_id", driveID),
					zap.String("email", email),
					zap.String("role", entitlementRole))

				// List permissions to find the existing one
				existingPerm, findErr := o.findExistingPermission(ctx, driveID, email)
				if findErr != nil {
					return nil, nil, fmt.Errorf("google-workspace: permission exists but failed to retrieve it: %w", findErr)
				}
				createdPerm = existingPerm
			} else {
				return nil, nil, fmt.Errorf("google-workspace: failed to create permission on shared drive: %w", err)
			}
		} else {
			return nil, nil, fmt.Errorf("google-workspace: failed to create permission on shared drive: %w", err)
		}
	}

	v1Identifier := &v2.V1Identifier{
		Id: V1GrantID(fmt.Sprintf("%s:%s", entitlementRole, driveID), principal.Id.Resource),
	}

	permissionAnnotation := &v2.ExternalLink{
		Url: fmt.Sprintf("permission:%s", createdPerm.Id),
	}

	grant := sdkGrant.NewGrant(
		entitlement.Resource,
		entitlementRole,
		principal.Id,
		sdkGrant.WithAnnotation(v1Identifier),
		sdkGrant.WithAnnotation(permissionAnnotation),
	)

	return []*v2.Grant{grant}, nil, nil
}

// findExistingPermission finds an existing permission by email address
func (o *sharedDriveResourceType) findExistingPermission(ctx context.Context, driveID, email string) (*drive.Permission, error) {
	permissions, err := o.driveService.Permissions.List(driveID).
		UseDomainAdminAccess(true).
		SupportsAllDrives(true).
		Fields("permissions(id, emailAddress, role, type)").
		Context(ctx).Do()

	if err != nil {
		return nil, err
	}

	for _, perm := range permissions.Permissions {
		if emailsEqual(perm.EmailAddress, email) {
			return perm, nil
		}
	}

	return nil, fmt.Errorf("permission not found for email %s", email)
}

// Revoke removes a permission from a shared drive
func (o *sharedDriveResourceType) Revoke(ctx context.Context, grant *v2.Grant) (annotations.Annotations, error) {
	if o.provisioningService == nil {
		return nil, fmt.Errorf("google-workspace: provisioning service not available for shared drives")
	}

	l := ctxzap.Extract(ctx)
	driveID := grant.Entitlement.Resource.Id.Resource

	// Try to extract permission ID from grant annotations
	var permissionID string
	for _, anno := range grant.Annotations {
		extLink := &v2.ExternalLink{}
		if err := anno.UnmarshalTo(extLink); err == nil {
			if len(extLink.Url) > 11 && extLink.Url[:11] == "permission:" {
				permissionID = extLink.Url[11:]
				break
			}
		}
	}

	// If we don't have the permission ID, look it up
	if permissionID == "" {
		var email string
		var err error

		switch grant.Principal.Id.ResourceType {
		case resourceTypeUser.Id:
			email, err = o.lookupUserEmail(ctx, grant.Principal.Id.Resource)
		case resourceTypeGroup.Id:
			email, err = o.lookupGroupEmail(ctx, grant.Principal.Id.Resource)
		default:
			return nil, fmt.Errorf("google-workspace: unsupported principal type %s for shared drive revoke", grant.Principal.Id.ResourceType)
		}

		if err != nil {
			return nil, fmt.Errorf("google-workspace: failed to lookup email for principal %s: %w", grant.Principal.Id.Resource, err)
		}

		existingPerm, err := o.findExistingPermission(ctx, driveID, email)
		if err != nil {
			// Permission might already be deleted
			l.Info("google-workspace: permission not found, may already be deleted",
				zap.String("drive_id", driveID),
				zap.String("email", email))
			return nil, nil
		}
		permissionID = existingPerm.Id
	}

	// Delete the permission
	err := o.provisioningService.Permissions.Delete(driveID, permissionID).
		UseDomainAdminAccess(true).
		SupportsAllDrives(true).
		Context(ctx).Do()

	if err != nil {
		gerr := &googleapi.Error{}
		if errors.As(err, &gerr) {
			// Handle not found (already deleted) - this is idempotent
			if gerr.Code == http.StatusNotFound {
				l.Info("google-workspace: permission already deleted from shared drive",
					zap.String("drive_id", driveID),
					zap.String("permission_id", permissionID))
				return nil, nil
			}
		}
		return nil, fmt.Errorf("google-workspace: failed to delete permission from shared drive: %w", err)
	}

	l.Info("google-workspace: successfully revoked permission from shared drive",
		zap.String("drive_id", driveID),
		zap.String("permission_id", permissionID))

	return nil, nil
}

// Get retrieves a specific shared drive by ID
func (o *sharedDriveResourceType) Get(ctx context.Context, resourceId *v2.ResourceId, parentResourceId *v2.ResourceId) (*v2.Resource, annotations.Annotations, error) {
	l := ctxzap.Extract(ctx)

	d, err := o.driveService.Drives.Get(resourceId.Resource).
		UseDomainAdminAccess(true).
		Context(ctx).Do()

	if err != nil {
		return nil, nil, fmt.Errorf("google-workspace: failed to retrieve shared drive: %s, %w", resourceId.Resource, err)
	}

	if d.Id == "" {
		l.Error("google-workspace: shared drive had no id", zap.String("name", d.Name))
		return nil, nil, nil
	}

	profile := sharedDriveProfile(d)
	traitOpts := []sdkResource.AppTraitOption{sdkResource.WithAppProfile(profile)}
	resourceOpts := []sdkResource.ResourceOption{
		sdkResource.WithAnnotation(&v2.V1Identifier{
			Id: d.Id,
		}),
		sdkResource.WithAnnotation(&v2.RawId{
			Id: d.Id,
		}),
	}

	driveResource, err := sdkResource.NewAppResource(d.Name, resourceTypeSharedDrive, d.Id, traitOpts, resourceOpts...)
	if err != nil {
		return nil, nil, err
	}

	return driveResource, nil, nil
}

// sharedDriveProfile creates a profile map for a shared drive
func sharedDriveProfile(d *drive.Drive) map[string]interface{} {
	profile := make(map[string]interface{})
	profile["drive_id"] = d.Id
	profile["drive_name"] = d.Name
	if d.CreatedTime != "" {
		profile["created_time"] = d.CreatedTime
	}
	if d.Hidden {
		profile["hidden"] = d.Hidden
	}
	return profile
}

// sharedDriveBuilder creates a new shared drive resource type
func sharedDriveBuilder(
	driveService *drive.Service,
	adminService *directoryAdmin.Service,
	provisioningService *drive.Service,
) *sharedDriveResourceType {
	return &sharedDriveResourceType{
		resourceType:        resourceTypeSharedDrive,
		driveService:        driveService,
		adminService:        adminService,
		provisioningService: provisioningService,
		userIDCache:         newIDCache(),
		groupIDCache:        newIDCache(),
	}
}
