/*
Copyright (c) 2026 Red Hat Inc.

Licensed under the Apache License, Version 2.0 (the "License"); you may not use this file except in compliance with the
License. You may obtain a copy of the License at

  http://www.apache.org/licenses/LICENSE-2.0

Unless required by applicable law or agreed to in writing, software distributed under the License is distributed on an
"AS IS" BASIS, WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied. See the License for the specific
language governing permissions and limitations under the License.
*/

package rolebinding

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"slices"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"

	"github.com/osac-project/osac/fulfillment-service/internal/apiclient"
	"github.com/osac-project/osac/fulfillment-service/internal/auth"
	"github.com/osac-project/osac/fulfillment-service/internal/authz"
	"github.com/osac-project/osac/fulfillment-service/internal/controllers"
	"github.com/osac-project/osac/fulfillment-service/internal/controllers/finalizers"
	"github.com/osac-project/osac/fulfillment-service/internal/database/dao"
	"github.com/osac-project/osac/fulfillment-service/internal/idp"
	"github.com/osac-project/osac/fulfillment-service/internal/masks"
	privatev1 "github.com/osac-project/osac/proto/gen/osac/private/v1"
)

// FunctionBuilder contains the data needed to build instances of the reconciler function.
type FunctionBuilder struct {
	logger     *slog.Logger
	connection *grpc.ClientConn
	idpClient  idp.ClientInterface
}

// NewFunction creates a builder that can be used to configure and create reconciler functions.
func NewFunction() *FunctionBuilder {
	return &FunctionBuilder{}
}

// SetLogger sets the logger that the reconciler will use to write log messages.
func (b *FunctionBuilder) SetLogger(value *slog.Logger) *FunctionBuilder {
	b.logger = value
	return b
}

// SetConnection sets the gRPC connection that the reconciler will use to communicate with the API server.
func (b *FunctionBuilder) SetConnection(value *grpc.ClientConn) *FunctionBuilder {
	b.connection = value
	return b
}

// SetIdpClient sets the IDP client that the reconciler will use to assign roles to users.
func (b *FunctionBuilder) SetIdpClient(value idp.ClientInterface) *FunctionBuilder {
	b.idpClient = value
	return b
}

// Build uses the data stored in the builder to create and configure a new reconciler function.
func (b *FunctionBuilder) Build() (result *function, err error) {
	if b.logger == nil {
		err = errors.New("logger is mandatory")
		return
	}
	if b.connection == nil {
		err = errors.New("connection is mandatory")
		return
	}
	if b.idpClient == nil {
		err = errors.New("IDP client is mandatory")
		return
	}

	result = &function{
		logger:             b.logger,
		roleBindingsClient: privatev1.NewRoleBindingsClient(b.connection),
		usersClient:        privatev1.NewUsersClient(b.connection),
		idpClient:          b.idpClient,
		maskCalculator: masks.NewCalculator().
			Build(),
	}
	return
}

// function is the implementation of the reconciler function.
type function struct {
	logger             *slog.Logger
	roleBindingsClient privatev1.RoleBindingsClient
	usersClient        privatev1.UsersClient
	idpClient          idp.ClientInterface
	maskCalculator     *masks.Calculator
}

const projectionRetryDelay = 2 * time.Second

// Run reconciles the Keycloak projection of a persisted RoleBinding.
func (r *function) Run(ctx context.Context, binding *privatev1.RoleBinding) error {
	before := proto.Clone(binding).(*privatev1.RoleBinding)
	projectionErr := r.reconcile(ctx, binding)
	if projectionErr != nil {
		binding.GetStatus().SetState(privatev1.RoleBindingState_ROLE_BINDING_STATE_FAILED)
		binding.GetStatus().SetMessage("Keycloak role projection will be retried")
	}
	mask := r.maskCalculator.Calculate(before, binding)
	if len(mask.GetPaths()) > 0 {
		_, err := r.roleBindingsClient.Update(ctx, privatev1.RoleBindingsUpdateRequest_builder{
			Object: binding, UpdateMask: mask, Lock: true,
		}.Build())
		if err != nil {
			return errors.Join(err, projectionErr)
		}
	}
	if projectionErr != nil {
		return controllers.RequeueAfter(projectionErr, projectionRetryDelay)
	}
	return nil
}

func realmRole(binding *privatev1.RoleBinding) string {
	ref := binding.GetSpec().GetRole()
	return auth.ProjectedRealmRole(authz.RoleKey{ID: ref.GetId(), Tenant: ref.GetTenant()})
}

func (r *function) reconcile(ctx context.Context, binding *privatev1.RoleBinding) error {
	metadata := binding.GetMetadata()
	if metadata == nil {
		metadata = &privatev1.Metadata{}
		binding.SetMetadata(metadata)
	}
	finalizer := slices.Contains(metadata.GetFinalizers(), finalizers.Controller)
	deleting := metadata.HasDeletionTimestamp()
	if deleting && !finalizer {
		return nil
	}
	if !binding.HasStatus() {
		binding.SetStatus(&privatev1.RoleBindingStatus{})
	}
	bindingStatus := binding.GetStatus()
	tracked := bindingStatus.GetUsers()
	var desired []*privatev1.UserReference
	if !deleting && realmRole(binding) != "" {
		desired = binding.GetSpec().GetUsers()
	}
	if !finalizer && len(desired) > 0 {
		metadata.SetFinalizers(append(metadata.GetFinalizers(), finalizers.Controller))
	}

	// Record every user we may touch before calling Keycloak. A later update or
	// deletion can then clean up even if a projection call had an ambiguous outcome.
	users := make(map[string]bool, len(tracked)+len(desired))
	for _, user := range tracked {
		users[user.GetId()] = false
	}
	for _, user := range desired {
		users[user.GetId()] = true
	}
	if len(users) > len(tracked) || (!finalizer && len(desired) > 0) {
		trackedIDs := make(map[string]bool, len(tracked))
		for _, user := range tracked {
			trackedIDs[user.GetId()] = true
		}
		for _, user := range desired {
			if !trackedIDs[user.GetId()] {
				tracked = append(tracked, user)
				trackedIDs[user.GetId()] = true
			}
		}
		bindingStatus.SetUsers(tracked)
		bindingStatus.SetState(privatev1.RoleBindingState_ROLE_BINDING_STATE_PENDING)
		bindingStatus.SetMessage("Waiting for Keycloak role projection")
		return nil
	}

	var projectionErr error
	for id, stillDesired := range users {
		if err := r.reconcileUser(ctx, id, stillDesired); err != nil {
			projectionErr = errors.Join(projectionErr, fmt.Errorf("reconcile realm roles for User %q: %w", id, err))
		}
	}
	if projectionErr != nil {
		return projectionErr
	}
	if deleting {
		metadata.SetFinalizers(slices.DeleteFunc(metadata.GetFinalizers(), func(value string) bool {
			return value == finalizers.Controller
		}))
		return nil
	}

	bindingStatus.SetUsers(desired)
	bindingStatus.SetState(privatev1.RoleBindingState_ROLE_BINDING_STATE_READY)
	bindingStatus.ClearMessage()
	return nil
}

func (r *function) reconcileUser(ctx context.Context, id string, stillDesired bool) error {
	result, err := r.usersClient.Get(ctx, privatev1.UsersGetRequest_builder{Id: id}.Build())
	if status.Code(err) == codes.NotFound && !stillDesired {
		return nil
	}
	if err != nil {
		return err
	}
	user := result.GetObject()
	keycloakID := user.GetStatus().GetKeycloakUserId()
	if keycloakID == "" {
		if stillDesired && !user.GetMetadata().HasDeletionTimestamp() {
			return errors.New("waiting for the User's Keycloak identity")
		}
		return nil
	}
	wanted, err := r.desiredRealmRoles(ctx, keycloakID)
	if err != nil {
		return err
	}

	tenant := user.GetMetadata().GetTenant()
	current, err := r.idpClient.GetUserTenantRoles(ctx, tenant, keycloakID)
	if err != nil {
		var apiErr *apiclient.APIError
		if !stillDesired && errors.As(err, &apiErr) && apiErr.StatusCode == http.StatusNotFound {
			return nil
		}
		return err
	}

	var remove, assign []*idp.Role
	for _, role := range current {
		switch role.Name {
		case auth.CloudProviderAdminRole, auth.TenantAdminRole, auth.TenantIDPManagerRole:
			if !wanted[role.Name] {
				remove = append(remove, role)
			}
			delete(wanted, role.Name)
		}
	}
	for role := range wanted {
		assign = append(assign, &idp.Role{Name: role})
	}
	if len(remove) > 0 {
		if err = r.idpClient.RemoveTenantRolesFromUser(ctx, tenant, keycloakID, remove); err != nil {
			return fmt.Errorf("remove projected realm roles: %w", err)
		}
	}
	if len(assign) > 0 {
		if err = r.idpClient.AssignTenantRolesToUser(ctx, tenant, keycloakID, assign); err != nil {
			return fmt.Errorf("assign projected realm roles: %w", err)
		}
	}
	return nil
}

// A Keycloak realm role is attached to the realm user, so bindings for all
// Fulfillment Users representing that identity contribute to its projection.
func (r *function) desiredRealmRoles(ctx context.Context, keycloakID string) (map[string]bool, error) {
	filter := fmt.Sprintf("this.status.keycloak_user_id == %q && this.metadata.deletion_timestamp == null", keycloakID)
	wanted := make(map[string]bool)
	users, err := dao.DrainPages(ctx, func(ctx context.Context, limit, offset int32) ([]*privatev1.User, int32, error) {
		page, err := r.usersClient.List(ctx, privatev1.UsersListRequest_builder{
			Filter: &filter, Limit: &limit, Offset: &offset,
		}.Build())
		return page.GetItems(), page.GetTotal(), err
	})
	if err != nil {
		return nil, fmt.Errorf("list Users for Keycloak identity: %w", err)
	}
	for _, user := range users {
		if user.GetSpec().GetEnabled() {
			if err := r.collectUserRoles(ctx, user, wanted); err != nil {
				return nil, err
			}
		}
	}
	return wanted, nil
}

func (r *function) collectUserRoles(ctx context.Context, user *privatev1.User, wanted map[string]bool) error {
	tenant := user.GetMetadata().GetTenant()
	filter := fmt.Sprintf("this.metadata.tenant == %q && this.spec.users.exists(u, u.id == %q) && this.metadata.deletion_timestamp == null",
		tenant, user.GetId())
	bindings, err := dao.DrainPages(ctx, func(ctx context.Context, limit, offset int32) ([]*privatev1.RoleBinding, int32, error) {
		page, err := r.roleBindingsClient.List(ctx, privatev1.RoleBindingsListRequest_builder{
			Filter: &filter, Limit: &limit, Offset: &offset,
		}.Build())
		return page.GetItems(), page.GetTotal(), err
	})
	if err != nil {
		return fmt.Errorf("list RoleBindings for User %q: %w", user.GetId(), err)
	}
	for _, binding := range bindings {
		if role := realmRole(binding); role != "" && (role != auth.CloudProviderAdminRole || tenant == auth.SystemTenant) {
			wanted[role] = true
		}
	}
	return nil
}
