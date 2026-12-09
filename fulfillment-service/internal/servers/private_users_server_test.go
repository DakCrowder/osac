/*
Copyright (c) 2026 Red Hat Inc.

Licensed under the Apache License, Version 2.0 (the "License"); you may not use this file except in compliance with the
License. You may obtain a copy of the License at

  http://www.apache.org/licenses/LICENSE-2.0

Unless required by applicable law or agreed to in writing, software distributed under the License is distributed on an
"AS IS" BASIS, WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied. See the License for the specific
language governing permissions and limitations under the License.
*/

package servers

import (
	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/osac-project/osac/fulfillment-service/internal/auth"
	"github.com/osac-project/osac/fulfillment-service/internal/database"
	privatev1 "github.com/osac-project/osac/proto/gen/osac/private/v1"
)

var _ = Describe("Users Server", func() {
	var privateServer *PrivateUsersServer

	BeforeEach(func() {
		var err error

		// Create server:
		privateServer, err = NewPrivateUsersServer().
			SetLogger(logger).
			SetAttributionLogic(attribution).
			SetTenancyLogic(tenancy).
			Build()
		Expect(err).ToNot(HaveOccurred())
	})

	Describe("Default role on creation", func() {
		const username = "onboarding-user"

		request := func() *privatev1.UsersCreateRequest {
			return privatev1.UsersCreateRequest_builder{Object: privatev1.User_builder{
				Metadata: privatev1.Metadata_builder{Name: username, Tenant: testTenant}.Build(),
				Spec:     privatev1.UserSpec_builder{Username: username}.Build(),
			}.Build()}.Build()
		}
		listBindings := func() []*privatev1.RoleBinding {
			response, err := privateServer.roleBindings.List(ctx, &privatev1.RoleBindingsListRequest{})
			Expect(err).ToNot(HaveOccurred())
			return response.GetItems()
		}
		setTenantDefault := func(roleID string) {
			_, err := suiteTx.Exec(ctx, `
				update tenants
				set data = jsonb_set(data, '{spec}', coalesce(data->'spec', '{}') ||
					jsonb_build_object('default_role', jsonb_build_object('id', $2::text)))
				where id = $1
			`, testTenant, roleID)
			Expect(err).ToNot(HaveOccurred())
		}
		DescribeTable("stores a canonical default binding",
			func(roleName, roleTenant string) {
				var roleID string
				if roleTenant == testTenant {
					roleID = "local-default"
					_, err := suiteTx.Exec(ctx, "insert into roles (id, name, tenant, data) values ($1, $2, $3, '{}')",
						roleID, roleName, roleTenant)
					Expect(err).ToNot(HaveOccurred())
					setTenantDefault(roleID)
				} else {
					Expect(suiteTx.QueryRow(ctx, "select id from roles where name = $1 and tenant = $2",
						roleName, roleTenant).Scan(&roleID)).To(Succeed())
				}

				response, err := privateServer.Create(ctx, request())
				Expect(err).ToNot(HaveOccurred())
				user := response.GetObject()
				bindings := listBindings()
				Expect(bindings).To(HaveLen(1))
				binding := bindings[0]
				Expect(binding.GetMetadata().GetCreator()).To(Equal(auth.SystemTenant))
				Expect(binding.GetMetadata().GetName()).To(MatchRegexp("^default-user-[0-9a-f]{32}$"))
				role := binding.GetSpec().GetRole()
				Expect(role.GetId()).To(Equal(roleID))
				Expect(role.GetName()).To(Equal(roleName))
				Expect(role.GetTenant()).To(Equal(roleTenant))
				Expect(role.GetShared()).To(Equal(roleTenant == auth.SharedTenant))
				users := binding.GetSpec().GetUsers()
				Expect(users).To(HaveLen(1))
				Expect(users[0].GetId()).To(Equal(user.GetId()))
				Expect(users[0].GetTenant()).To(Equal(user.GetMetadata().GetTenant()))
			},
			Entry("uses the tenant's configured Role", "custom-default", testTenant),
			Entry("falls back to the shared Role", "tenant-user", auth.SharedTenant),
		)

		It("creates only the User when no default is configured", func() {
			_, err := suiteTx.Exec(ctx, "update tenants set data = data #- '{spec,default_role}' where id = $1", auth.SharedTenant)
			Expect(err).ToNot(HaveOccurred())

			response, err := privateServer.Create(ctx, request())
			Expect(err).ToNot(HaveOccurred())
			Expect(response.GetObject().GetId()).ToNot(BeEmpty())
			Expect(listBindings()).To(BeEmpty())
		})

		It("writes neither object during a dry run", func() {
			_, err := privateServer.Create(dryRunCtx(), request())
			Expect(err).ToNot(HaveOccurred())
			response, err := privateServer.List(ctx, &privatev1.UsersListRequest{})
			Expect(err).ToNot(HaveOccurred())
			Expect(response.GetItems()).To(BeEmpty())
			Expect(listBindings()).To(BeEmpty())
		})

		DescribeTable("rolls back the User when the default cannot be assigned",
			func(prepare func(string), wantCode codes.Code) {
				// A caller-supplied ID can be longer than a DNS label and include other characters.
				const userID = "urn:osac:user:identifier-longer-than-the-maximum-length-of-a-dns-label"
				prepare(userID)
				Expect(suiteTx.End(ctx)).To(Succeed())
				suiteTx = nil

				tx, err := tm.Begin(ctx)
				Expect(err).ToNot(HaveOccurred())
				req := request()
				req.GetObject().SetId(userID)
				_, createErr := privateServer.Create(database.TxIntoContext(ctx, tx), req)
				Expect(tx.End(ctx)).To(Succeed())
				Expect(status.Code(createErr)).To(Equal(wantCode))
				var exists bool
				Expect(testPool.QueryRow(ctx, "select exists (select 1 from users where tenant = $1 and name = $2)",
					testTenant, username).Scan(&exists)).To(Succeed())
				Expect(exists).To(BeFalse())
			},
			Entry("fails when its configured Role is unavailable", func(string) {
				setTenantDefault("missing-default")
			}, codes.InvalidArgument),
			Entry("fails when binding insertion fails", func(string) {
				_, err := suiteTx.Exec(ctx, "alter table role_bindings add constraint reject_new_bindings check (false) not valid")
				Expect(err).To(Succeed())
			}, codes.Internal),
			Entry("fails when the generated name belongs to another binding", func(userID string) {
				_, err := suiteTx.Exec(ctx, `
					insert into role_bindings (id, name, tenant, data) values ('existing-binding', $1, $2, '{}')
					`, userDefaultRoleBindingName(userID), auth.SharedTenant)
				Expect(err).To(Succeed())
			}, codes.FailedPrecondition),
		)
	})

	It("Creates a user", func() {
		// Create request:
		request := &privatev1.UsersCreateRequest{
			Object: &privatev1.User{
				Metadata: &privatev1.Metadata{
					Name:    "test-user",
					Project: "",
				},
				Spec: &privatev1.UserSpec{
					Username: "testuser",
					Email:    "test@example.com",
					Enabled:  true,
				},
			},
		}

		// Create user:
		response, err := privateServer.Create(ctx, request)
		Expect(err).ToNot(HaveOccurred())
		Expect(response).ToNot(BeNil())
		Expect(response.Object).ToNot(BeNil())
		Expect(response.Object.Id).ToNot(BeEmpty())
		Expect(response.Object.Metadata.Name).To(Equal("test-user"))
		Expect(response.Object.Spec.Username).To(Equal("testuser"))
	})

	It("Rejects creating a user in a named project", func() {
		_, err := privateServer.Create(ctx, &privatev1.UsersCreateRequest{
			Object: &privatev1.User{
				Metadata: &privatev1.Metadata{Name: "named-project-user", Project: "my-project"},
				Spec:     &privatev1.UserSpec{Username: "default-project-user"},
			},
		})
		Expect(status.Code(err)).To(Equal(codes.InvalidArgument))
		Expect(err).To(MatchError("rpc error: code = InvalidArgument desc = field 'metadata.project' must be empty"))
	})

	It("Lists users", func() {
		// Create a user first:
		createReq := &privatev1.UsersCreateRequest{
			Object: &privatev1.User{
				Metadata: &privatev1.Metadata{
					Name: "test-user",
				},
				Spec: &privatev1.UserSpec{
					Username: "testuser",
					Email:    "test@example.com",
				},
			},
		}
		_, err := privateServer.Create(ctx, createReq)
		Expect(err).ToNot(HaveOccurred())

		// List users:
		listResp, err := privateServer.List(ctx, &privatev1.UsersListRequest{})
		Expect(err).ToNot(HaveOccurred())
		Expect(listResp.Size).To(Equal(int32(1)))
		Expect(listResp.Items).To(HaveLen(1))
		Expect(listResp.Items[0].Metadata.Name).To(Equal("test-user"))
	})

	It("Gets a user by ID", func() {
		// Create a user:
		createReq := &privatev1.UsersCreateRequest{
			Object: &privatev1.User{
				Metadata: &privatev1.Metadata{
					Name: "test-user",
				},
				Spec: &privatev1.UserSpec{
					Username: "testuser",
					Email:    "test@example.com",
				},
			},
		}
		createResp, err := privateServer.Create(ctx, createReq)
		Expect(err).ToNot(HaveOccurred())

		// Get the user:
		getResp, err := privateServer.Get(ctx, &privatev1.UsersGetRequest{
			Id: createResp.Object.Id,
		})
		Expect(err).ToNot(HaveOccurred())
		Expect(getResp.Object.Id).To(Equal(createResp.Object.Id))
		Expect(getResp.Object.Metadata.Name).To(Equal("test-user"))
	})

	It("Deletes a user", func() {
		// Create a user:
		createReq := &privatev1.UsersCreateRequest{
			Object: &privatev1.User{
				Metadata: &privatev1.Metadata{
					Name: "test-user",
				},
				Spec: &privatev1.UserSpec{
					Username: "testuser",
					Email:    "test@example.com",
				},
			},
		}
		createResp, err := privateServer.Create(ctx, createReq)
		Expect(err).ToNot(HaveOccurred())

		// Delete the user:
		_, err = privateServer.Delete(ctx, &privatev1.UsersDeleteRequest{
			Id: createResp.Object.Id,
		})
		Expect(err).ToNot(HaveOccurred())
	})

	It("Prunes credentials from listed users", func() {
		// Create a user with credentials:
		password := "secret123"
		_, err := privateServer.Create(ctx, &privatev1.UsersCreateRequest{
			Object: &privatev1.User{
				Metadata: &privatev1.Metadata{
					Name: "cred-user",
				},
				Spec: &privatev1.UserSpec{
					Username: "creduser",
					Email:    "cred@example.com",
					Credentials: &privatev1.UserCredentials{
						Password: &password,
					},
				},
			},
		})
		Expect(err).ToNot(HaveOccurred())

		// List and verify credentials are pruned:
		listResp, err := privateServer.List(ctx, &privatev1.UsersListRequest{})
		Expect(err).ToNot(HaveOccurred())
		Expect(listResp.Items).To(HaveLen(1))
		Expect(listResp.Items[0].Spec.HasCredentials()).To(BeFalse())
	})

	It("Preserves credentials in fetched user", func() {
		// Create a user with credentials:
		password := "secret123"
		createResp, err := privateServer.Create(ctx, &privatev1.UsersCreateRequest{
			Object: &privatev1.User{
				Metadata: &privatev1.Metadata{
					Name: "cred-user",
				},
				Spec: &privatev1.UserSpec{
					Username: "creduser",
					Email:    "cred@example.com",
					Credentials: &privatev1.UserCredentials{
						Password: &password,
					},
				},
			},
		})
		Expect(err).ToNot(HaveOccurred())

		// Get and verify credentials are preserved so controllers can access them:
		getResp, err := privateServer.Get(ctx, &privatev1.UsersGetRequest{
			Id: createResp.Object.Id,
		})
		Expect(err).ToNot(HaveOccurred())
		Expect(getResp.Object.Spec.HasCredentials()).To(BeTrue())
	})

	It("Preserves credentials in updated user", func() {
		// Create a user with credentials:
		password := "secret123"
		createResp, err := privateServer.Create(ctx, &privatev1.UsersCreateRequest{
			Object: &privatev1.User{
				Metadata: &privatev1.Metadata{
					Name: "cred-user",
				},
				Spec: &privatev1.UserSpec{
					Username: "creduser",
					Email:    "cred@example.com",
				},
			},
		})
		Expect(err).ToNot(HaveOccurred())
		name := createResp.Object.GetMetadata().GetName()
		// Update with credentials and verify they are preserved so controllers can access them:
		updateResp, err := privateServer.Update(ctx, &privatev1.UsersUpdateRequest{
			Object: &privatev1.User{
				Id:       createResp.Object.Id,
				Metadata: privatev1.Metadata_builder{Name: name}.Build(),
				Spec: &privatev1.UserSpec{
					Email: "updated@example.com",
					Credentials: &privatev1.UserCredentials{
						Password: &password,
					},
				},
			},
		})
		Expect(err).ToNot(HaveOccurred())
		Expect(updateResp.Object.Spec.HasCredentials()).To(BeTrue())
	})

	It("Updates a user", func() {
		// Create a user:
		createReq := &privatev1.UsersCreateRequest{
			Object: &privatev1.User{
				Metadata: &privatev1.Metadata{
					Name: "test-user",
				},
				Spec: &privatev1.UserSpec{
					Username: "testuser",
					Email:    "test@example.com",
				},
			},
		}
		createResp, err := privateServer.Create(ctx, createReq)
		Expect(err).ToNot(HaveOccurred())
		name := createResp.Object.GetMetadata().GetName()

		// Update the user:
		updateReq := &privatev1.UsersUpdateRequest{
			Object: &privatev1.User{
				Id:       createResp.Object.Id,
				Metadata: privatev1.Metadata_builder{Name: name}.Build(),
				Spec: &privatev1.UserSpec{
					Email: "updated@example.com",
				},
			},
		}
		updateResp, err := privateServer.Update(ctx, updateReq)
		Expect(err).ToNot(HaveOccurred())
		Expect(updateResp.Object.Spec.Email).To(Equal("updated@example.com"))
	})
})
