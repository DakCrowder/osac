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
	"net/http"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/osac-project/osac/fulfillment-service/internal/auth"
	"github.com/osac-project/osac/fulfillment-service/internal/uuid"
	privatev1 "github.com/osac-project/osac/proto/gen/osac/private/v1"
	publicv1 "github.com/osac-project/osac/proto/gen/osac/public/v1"
)

var _ = Describe("Role binding authorization", func() {
	It("uses live API grants before and after projection, even with the same token", func(ctx context.Context) {
		admin := tool.InternalView().AdminConn()
		username := "role-binding-auth-" + uuid.New()[24:]
		userID, keycloakID := createRoleBindingTestUser(ctx, privatev1.NewUsersClient(admin), username,
			privatev1.Metadata_builder{Name: username, Tenant: usersGroup}.Build())
		Expect(tool.ensureUserInOrg(ctx, username, usersGroup)).To(Succeed())

		// A direct Keycloak grant must never authorize the API on its own.
		assignKeycloakRealmRole(ctx, keycloakID, getOrCreateKeycloakTenantAdminRole(ctx))
		source, err := tool.makeKeycloakTokenSource(ctx, username, usersPassword)
		Expect(err).NotTo(HaveOccurred())
		Expect(readerTokenRoles(ctx, source)).To(ContainElement("tenant-admin"))
		token, err := source.Token(ctx)
		Expect(err).NotTo(HaveOccurred())
		fixed, err := auth.NewStaticTokenSource().SetLogger(tool.logger).SetToken(token).Build()
		Expect(err).NotTo(HaveOccurred())
		conn, err := tool.makeGrpcConn(externalServiceAddr, fixed)
		Expect(err).NotTo(HaveOccurred())
		DeferCleanup(conn.Close)

		check := func(expected bool) {
			_, err := publicv1.NewUsersClient(conn).List(ctx, publicv1.UsersListRequest_builder{}.Build())
			code := codes.PermissionDenied
			if expected {
				code = codes.OK
			}
			Expect(status.Code(err)).To(Equal(code))
			review, err := publicv1.NewSelfSubjectAccessReviewsClient(conn).Create(ctx, publicv1.SelfSubjectAccessReviewsCreateRequest_builder{
				Object: publicv1.SelfSubjectAccessReview_builder{
					Metadata: publicv1.Metadata_builder{Name: "users-list-review", Tenant: usersGroup}.Build(),
					Spec:     publicv1.SelfSubjectAccessReviewSpec_builder{Service: publicv1.Users_ServiceDesc.ServiceName, Method: "List"}.Build(),
				}.Build(),
			}.Build())
			Expect(err).NotTo(HaveOccurred())
			Expect(review.GetObject().GetStatus().GetAllowed()).To(Equal(expected))
		}
		check(false)
		id, err := createHumanRoleBinding(ctx, admin, usersGroup, userID, "tenant-admin", username)
		Expect(err).NotTo(HaveOccurred())
		bindings := privatev1.NewRoleBindingsClient(admin)
		DeferCleanup(func(ctx context.Context) {
			_, err := bindings.Delete(ctx, privatev1.RoleBindingsDeleteRequest_builder{Id: id}.Build())
			Expect(status.Code(err)).To(BeElementOf(codes.OK, codes.NotFound))
		})
		check(true)
		_, err = bindings.Delete(ctx, privatev1.RoleBindingsDeleteRequest_builder{Id: id}.Build())
		Expect(err).NotTo(HaveOccurred())
		check(false)
	})

	It("ignores the legacy admins group for human API access", func(ctx context.Context) {
		username := "group-auth-" + uuid.New()[24:]
		admin := tool.InternalView().AdminConn()
		_, keycloakID := createRoleBindingTestUser(ctx, privatev1.NewUsersClient(admin), username,
			privatev1.Metadata_builder{Name: username, Tenant: usersGroup}.Build())
		Expect(tool.ensureUserInOrg(ctx, username, usersGroup)).To(Succeed())
		groupCode, body, err := tool.KeycloakAdminRequest(ctx, http.MethodGet, "/groups?search=admins&exact=true", nil)
		Expect(err).NotTo(HaveOccurred())
		Expect(groupCode).To(Equal(http.StatusOK))
		var groups []struct{ ID string }
		Expect(json.Unmarshal(body, &groups)).To(Succeed())
		Expect(groups).To(HaveLen(1))
		code, _, err := tool.KeycloakAdminRequest(ctx, http.MethodPut, "/users/"+keycloakID+"/groups/"+groups[0].ID, nil)
		Expect(err).NotTo(HaveOccurred())
		Expect(code).To(Equal(http.StatusNoContent))
		source, err := tool.makeKeycloakTokenSource(ctx, username, usersPassword)
		Expect(err).NotTo(HaveOccurred())
		conn, err := tool.makeGrpcConn(internalServiceAddr, source)
		Expect(err).NotTo(HaveOccurred())
		DeferCleanup(conn.Close)
		_, err = privatev1.NewTenantsClient(conn).List(ctx, privatev1.TenantsListRequest_builder{}.Build())
		Expect(status.Code(err)).To(Equal(codes.PermissionDenied))
	})
})
