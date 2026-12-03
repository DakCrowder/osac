package it

import (
	"context"
	"fmt"
	"time"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/osac-project/osac/fulfillment-service/internal/authz"
	"github.com/osac-project/osac/fulfillment-service/internal/uuid"
	privatev1 "github.com/osac-project/osac/proto/gen/osac/private/v1"
)

func fixtureUserID(ctx context.Context, tenant, username string) string {
	GinkgoHelper()
	users := privatev1.NewUsersClient(tool.InternalView().AdminConn())
	filter := fmt.Sprintf("this.metadata.tenant == %q && this.spec.username == %q && this.metadata.deletion_timestamp == null", tenant, username)
	result, err := users.List(ctx, privatev1.UsersListRequest_builder{Filter: &filter, Limit: new(int32(2))}.Build())
	Expect(err).ToNot(HaveOccurred())
	Expect(result.GetItems()).To(HaveLen(1))
	return result.GetItems()[0].GetId()
}

func grantFixtureTenantAdmin(ctx context.Context, tenant, userID string) func(context.Context) {
	GinkgoHelper()
	bindings := privatev1.NewRoleBindingsClient(tool.InternalView().AdminConn())
	created, err := bindings.Create(ctx, privatev1.RoleBindingsCreateRequest_builder{
		Object: privatev1.RoleBinding_builder{
			Metadata: privatev1.Metadata_builder{Name: "fixture-tenant-admin-" + uuid.New()[24:], Tenant: tenant}.Build(),
			Spec: privatev1.RoleBindingSpec_builder{
				Role:  privatev1.RoleReference_builder{Id: authz.TenantAdminRoleID}.Build(),
				Users: []*privatev1.UserReference{privatev1.UserReference_builder{Id: userID}.Build()},
			}.Build(),
		}.Build(),
	}.Build())
	Expect(err).ToNot(HaveOccurred())
	bindingID := created.GetObject().GetId()
	revoked := false
	revoke := func(ctx context.Context) {
		GinkgoHelper()
		if revoked {
			return
		}
		_, err := bindings.Delete(ctx, privatev1.RoleBindingsDeleteRequest_builder{Id: bindingID}.Build())
		Expect(status.Code(err)).To(BeElementOf(codes.OK, codes.NotFound))
		Eventually(ctx, func(g Gomega) {
			_, err := bindings.Get(ctx, privatev1.RoleBindingsGetRequest_builder{Id: bindingID}.Build())
			g.Expect(status.Code(err)).To(Equal(codes.NotFound))
		}, time.Minute, time.Second).Should(Succeed())
		revoked = true
	}
	DeferCleanup(revoke)
	Eventually(ctx, func(g Gomega) {
		current, err := bindings.Get(ctx, privatev1.RoleBindingsGetRequest_builder{Id: bindingID}.Build())
		g.Expect(err).ToNot(HaveOccurred())
		g.Expect(current.GetObject().GetStatus().GetState()).To(Equal(privatev1.RoleBindingState_ROLE_BINDING_STATE_READY))
	}, time.Minute, time.Second).Should(Succeed())
	return revoke
}
