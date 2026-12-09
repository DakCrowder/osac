#!/usr/bin/env bash

# Reconcile the sample administrator through the private Fulfillment API.
bind_dev_tenant_admin() {
  local username="$1" keycloak_id="$2" token="$3"
  local name="${username//_/-}" binding_name="${TENANT}-${username//_/-}"
  local user_body binding_body existing
  user_body=$(jq -n --arg name "${name}" --arg tenant "${TENANT}" --arg username "${username}" --arg subject "${keycloak_id}" \
    '{metadata:{name:$name,tenant:$tenant},spec:{username:$username,enabled:true},status:{keycloakUserId:$subject}}')
  binding_body=$(jq -n --arg name "${binding_name}" --arg tenant "${TENANT}" --arg username "${name}" \
    '{metadata:{name:$name,tenant:$tenant},spec:{role:{name:"tenant-admin",tenant:"shared"},users:[{name:$username}]}}')

  # Pass the bearer token through curl's configuration input instead of argv.
  local -a client=(curl -fsS --connect-timeout 10 --max-time 30 --cacert "${FULFILLMENT_ROLE_CA}" --noproxy "${FULFILLMENT_ROLE_HOST}")
  if [[ -n "${FULFILLMENT_ROLE_PORT:-}" ]]; then
    client+=(--connect-to "${FULFILLMENT_ROLE_HOST}:${INTERNAL_PORT}:127.0.0.1:${FULFILLMENT_ROLE_PORT}")
  fi
  local base="https://${FULFILLMENT_ROLE_HOST}:${INTERNAL_PORT}/api/private/v1"
  local authorization="header = \"Authorization: Bearer ${token}\""
  existing=$("${client[@]}" --config - --get --data-urlencode "filter=this.metadata.tenant == \"${TENANT}\" && this.metadata.name == \"${name}\" && this.metadata.deletion_timestamp == null" \
    "${base}/users" <<< "${authorization}")
  if [[ $(jq -r '.total // 0' <<< "${existing}") == 0 ]]; then
    "${client[@]}" --config - -H 'Content-Type: application/json' --data "${user_body}" \
      "${base}/users" <<< "${authorization}" >/dev/null
  elif ! jq -e --arg username "${username}" '.items[0].spec.username == $username' <<< "${existing}" >/dev/null; then
    echo "Existing dev User does not match ${username}" >&2
    return 1
  fi

  existing=$("${client[@]}" --config - --get --data-urlencode "filter=this.metadata.tenant == \"${TENANT}\" && this.metadata.name == \"${binding_name}\" && this.metadata.deletion_timestamp == null" \
    "${base}/role_bindings" <<< "${authorization}")
  local binding_id
  if [[ $(jq -r '.total // 0' <<< "${existing}") == 0 ]]; then
    binding_id=$("${client[@]}" --config - -H 'Content-Type: application/json' --data "${binding_body}" \
      "${base}/role_bindings" <<< "${authorization}" | jq -er '.id')
  else
    binding_id=$(jq -er --arg username "${name}" \
      '.items[0] | select(.spec.role.name == "tenant-admin" and any(.spec.users[]; .name == $username)) | .id' <<< "${existing}")
  fi

  for _ in $(seq 1 30); do
    if "${client[@]}" --config - "${base}/role_bindings/${binding_id}" <<< "${authorization}" \
      | jq -e '.status.state == "ROLE_BINDING_STATE_READY"' >/dev/null; then
      return 0
    fi
    sleep 2
  done
  echo "Timed out waiting for the dev tenant-admin RoleBinding for ${username}" >&2
  return 1
}
