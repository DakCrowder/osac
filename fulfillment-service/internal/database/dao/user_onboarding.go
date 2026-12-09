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

package dao

import (
	"context"
	"fmt"

	"github.com/osac-project/osac/fulfillment-service/internal/auth"
	"github.com/osac-project/osac/fulfillment-service/internal/database"
)

// ResolveUserDefaultRoleID reads the configured default Role from the specified
// tenant, falling back to the shared tenant. It returns an empty ID if neither
// tenant has a default.
func ResolveUserDefaultRoleID(ctx context.Context, tenant string) (roleID string, err error) {
	tx, err := database.TxFromContext(ctx)
	if err != nil {
		return "", err
	}
	defer tx.ReportError(&err)

	err = tx.QueryRow(ctx, `
		select coalesce(nullif(t.data #>> '{spec,default_role,id}', ''),
			shared.data #>> '{spec,default_role,id}', '')
		from tenants t left join tenants shared on shared.id = $2 and shared.deletion_timestamp = 'epoch'
		where t.id = $1 and t.deletion_timestamp = 'epoch'
	`, tenant, auth.SharedTenant).Scan(&roleID)
	if err != nil {
		return "", fmt.Errorf("read tenant default Role: %w", err)
	}
	return roleID, nil
}
