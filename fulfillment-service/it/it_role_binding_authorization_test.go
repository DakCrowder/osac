/*
Copyright (c) 2026 Red Hat Inc.

Licensed under the Apache License, Version 2.0 (the "License");
you may not use this file except in compliance with the License.
You may obtain a copy of the License at

  http://www.apache.org/licenses/LICENSE-2.0

Unless required by applicable law or agreed to in writing, software
distributed under the License is distributed on an "AS IS" BASIS,
WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
See the License for the specific language governing permissions and
limitations under the License.
*/

package it

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"time"

	. "github.com/onsi/ginkgo/v2/dsl/core"
	. "github.com/onsi/gomega"
	"google.golang.org/grpc"
	grpccodes "google.golang.org/grpc/codes"
	grpcstatus "google.golang.org/grpc/status"

	"github.com/osac-project/osac/fulfillment-service/internal/authz"
	"github.com/osac-project/osac/fulfillment-service/internal/uuid"
	privatev1 "github.com/osac-project/osac/proto/gen/osac/private/v1"
	publicv1 "github.com/osac-project/osac/proto/gen/osac/public/v1"
)

var _ = Describe("Role binding authorization", func() {
	It("authorizes the first request and applies RoleBinding changes to an existing session", func(ctx context.Context) {
		adminConn := tool.InternalView().AdminConn()
		users := privatev1.NewUsersClient(adminConn)
		bindings := privatev1.NewRoleBindingsClient(adminConn)
		username := "named-auth-" + uuid.New()[24:32]
		code, _, err := tool.KeycloakAdminRequest(ctx, http.MethodPost, "/users", map[string]any{
			"username": username, "firstName": "RoleBinding", "lastName": "Fixture",
		})
		Expect(err).ToNot(HaveOccurred())
		Expect(code).To(Equal(http.StatusCreated))
		keycloakID, err := tool.keycloakEnsureUserReady(ctx, username)
		Expect(err).ToNot(HaveOccurred())
		DeferCleanup(func(cleanupCtx context.Context) {
			code, _, err := tool.KeycloakAdminRequest(cleanupCtx, http.MethodDelete, "/users/"+keycloakID, nil)
			Expect(err).ToNot(HaveOccurred())
			Expect(code).To(BeElementOf(http.StatusNoContent, http.StatusNotFound))
		})
		Expect(tool.ensureUserInOrg(ctx, username, usersGroup)).To(Succeed())

		makeConnection := func() *grpc.ClientConn {
			connection, err := tool.MakeUserConnection(ctx, username, usersPassword)
			Expect(err).ToNot(HaveOccurred())
			DeferCleanup(connection.Close)
			return connection
		}
		connection := makeConnection()
		projectClient := publicv1.NewProjectsClient(connection)
		firstRequests := make(chan error, 2)
		for range 2 {
			go func() {
				_, err := projectClient.List(ctx, &publicv1.ProjectsListRequest{})
				firstRequests <- err
			}()
		}
		for range 2 {
			var firstErr error
			Eventually(ctx, firstRequests, time.Minute).Should(Receive(&firstErr))
			Expect(firstErr).To(Succeed(), "each first request must see the user's onboarding binding")
		}
		_, err = publicv1.NewUsersClient(connection).List(ctx, &publicv1.UsersListRequest{})
		Expect(grpcstatus.Code(err)).To(Equal(grpccodes.PermissionDenied))

		filter := fmt.Sprintf("this.spec.username == %q && this.metadata.tenant == %q", username, usersGroup)
		result, err := users.List(ctx, privatev1.UsersListRequest_builder{Filter: &filter}.Build())
		Expect(err).ToNot(HaveOccurred())
		Expect(result.GetItems()).To(HaveLen(1))
		userID := result.GetItems()[0].GetId()
		DeferCleanup(func(cleanupCtx context.Context) error {
			_, err := users.Delete(cleanupCtx, privatev1.UsersDeleteRequest_builder{Id: userID}.Build())
			return err
		})
		created, err := bindings.Create(ctx, privatev1.RoleBindingsCreateRequest_builder{
			Object: privatev1.RoleBinding_builder{
				Metadata: privatev1.Metadata_builder{Name: username, Tenant: usersGroup}.Build(),
				Spec: privatev1.RoleBindingSpec_builder{
					Role:  privatev1.RoleReference_builder{Name: "tenant-admin", Tenant: "shared"}.Build(),
					Users: []*privatev1.UserReference{privatev1.UserReference_builder{Id: userID}.Build()},
				}.Build(),
			}.Build(),
		}.Build())
		Expect(err).ToNot(HaveOccurred())
		bindingID := created.GetObject().GetId()
		DeferCleanup(func(cleanupCtx context.Context) {
			_, err := bindings.Delete(cleanupCtx, privatev1.RoleBindingsDeleteRequest_builder{Id: bindingID}.Build())
			Expect(grpcstatus.Code(err)).To(BeElementOf(grpccodes.OK, grpccodes.NotFound))
		})

		_, err = publicv1.NewUsersClient(connection).List(ctx, &publicv1.UsersListRequest{})
		Expect(err).ToNot(HaveOccurred(), "API access must begin before Keycloak projection")
		Eventually(func(g Gomega) {
			current, err := bindings.Get(ctx, privatev1.RoleBindingsGetRequest_builder{Id: bindingID}.Build())
			g.Expect(err).ToNot(HaveOccurred())
			g.Expect(current.GetObject().GetStatus().GetState()).To(Equal(privatev1.RoleBindingState_ROLE_BINDING_STATE_READY))
		}, time.Minute, time.Second).Should(Succeed())

		reconnected := publicv1.NewUsersClient(makeConnection())
		_, err = reconnected.List(ctx, &publicv1.UsersListRequest{})
		Expect(err).ToNot(HaveOccurred())
		_, err = bindings.Delete(ctx, privatev1.RoleBindingsDeleteRequest_builder{Id: bindingID}.Build())
		Expect(err).ToNot(HaveOccurred())
		_, err = reconnected.List(ctx, &publicv1.UsersListRequest{})
		Expect(grpcstatus.Code(err)).To(Equal(grpccodes.PermissionDenied), "the projected realm role must not retain access")
	})

	It("requires an explicit provider binding for a member of the legacy admins group", func(ctx context.Context) {
		username := "legacy-admin-" + uuid.New()[24:32]
		adminConn := tool.InternalView().AdminConn()
		users := privatev1.NewUsersClient(adminConn)
		bindings := privatev1.NewRoleBindingsClient(adminConn)

		code, _, err := tool.KeycloakAdminRequest(ctx, http.MethodPost, "/users", map[string]any{
			"username": username, "firstName": "RoleBinding", "lastName": "Fixture",
		})
		Expect(err).ToNot(HaveOccurred())
		Expect(code).To(Equal(http.StatusCreated))
		keycloakID, err := tool.keycloakEnsureUserReady(ctx, username)
		Expect(err).ToNot(HaveOccurred())
		DeferCleanup(func(ctx context.Context) {
			code, _, err := tool.KeycloakAdminRequest(ctx, http.MethodDelete, "/users/"+keycloakID, nil)
			Expect(err).ToNot(HaveOccurred())
			Expect(code).To(BeElementOf(http.StatusNoContent, http.StatusNotFound))
		})
		Expect(tool.ensureUserInOrg(ctx, username, usersGroup)).To(Succeed())

		code, body, err := tool.KeycloakAdminRequest(ctx, http.MethodGet, "/groups?search=admins", nil)
		Expect(err).ToNot(HaveOccurred())
		Expect(code).To(Equal(http.StatusOK))
		var groups []struct {
			ID   string
			Path string
		}
		Expect(json.Unmarshal(body, &groups)).To(Succeed())
		var groupID string
		for _, group := range groups {
			if group.Path == "/admins" {
				groupID = group.ID
				break
			}
		}
		Expect(groupID).ToNot(BeEmpty())
		code, _, err = tool.KeycloakAdminRequest(ctx, http.MethodPut, "/users/"+keycloakID+"/groups/"+groupID, nil)
		Expect(err).ToNot(HaveOccurred())
		Expect(code).To(Equal(http.StatusNoContent))

		token, err := tool.makeKeycloakTokenSource(ctx, username, usersPassword)
		Expect(err).ToNot(HaveOccurred())
		conn, err := tool.makeGrpcConn(internalServiceAddr, token)
		Expect(err).ToNot(HaveOccurred())
		DeferCleanup(conn.Close)
		client := privatev1.NewTenantsClient(conn)
		_, err = client.List(ctx, &privatev1.TenantsListRequest{})
		Expect(grpcstatus.Code(err)).To(Equal(grpccodes.PermissionDenied))

		user, err := users.Create(ctx, privatev1.UsersCreateRequest_builder{
			Object: privatev1.User_builder{
				Metadata: privatev1.Metadata_builder{Name: username, Tenant: "system"}.Build(),
				Spec:     privatev1.UserSpec_builder{Username: username, Enabled: true}.Build(),
				Status:   privatev1.UserStatus_builder{KeycloakUserId: keycloakID}.Build(),
			}.Build(),
		}.Build())
		Expect(err).ToNot(HaveOccurred())
		DeferCleanup(func(ctx context.Context) error {
			_, err := users.Delete(ctx, privatev1.UsersDeleteRequest_builder{Id: user.GetObject().GetId()}.Build())
			return err
		})
		binding, err := bindings.Create(ctx, privatev1.RoleBindingsCreateRequest_builder{
			Object: privatev1.RoleBinding_builder{
				Metadata: privatev1.Metadata_builder{Name: username, Tenant: "system"}.Build(),
				Spec: privatev1.RoleBindingSpec_builder{
					Role:  privatev1.RoleReference_builder{Id: authz.ProviderAdminRoleID}.Build(),
					Users: []*privatev1.UserReference{privatev1.UserReference_builder{Id: user.GetObject().GetId()}.Build()},
				}.Build(),
			}.Build(),
		}.Build())
		Expect(err).ToNot(HaveOccurred())
		bindingID := binding.GetObject().GetId()
		DeferCleanup(func(ctx context.Context) {
			_, err := bindings.Delete(ctx, privatev1.RoleBindingsDeleteRequest_builder{Id: bindingID}.Build())
			Expect(grpcstatus.Code(err)).To(BeElementOf(grpccodes.OK, grpccodes.NotFound))
		})

		_, err = client.List(ctx, &privatev1.TenantsListRequest{})
		Expect(err).ToNot(HaveOccurred(), "the existing session sees the explicit binding")
		_, err = bindings.Delete(ctx, privatev1.RoleBindingsDeleteRequest_builder{Id: bindingID}.Build())
		Expect(err).ToNot(HaveOccurred())
		_, err = client.List(ctx, &privatev1.TenantsListRequest{})
		Expect(grpcstatus.Code(err)).To(Equal(grpccodes.PermissionDenied))
	})
})
