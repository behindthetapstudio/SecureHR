#!/usr/bin/env bash
# SecureHR on real Azure, step by step (episode 17). Run in Azure Cloud Shell (Bash) from the repo folder.
#   ./scripts/azure-live.sh entra     app registration: roles, scope, Graph permission, admin consent
#   ./scripts/azure-live.sh deploy    everything in infra/main.bicep
#   ./scripts/azure-live.sh finish    redirect URIs + federated credential (no client secret)
#   ./scripts/azure-live.sh users     test people at Hoysala Cycleworks, their managers and their app roles
#   ./scripts/azure-live.sh status    URLs and what's running
#   ./scripts/azure-live.sh delete    delete the resource group, the app registration and the test users
set -euo pipefail
cd "$(dirname "$0")/.."

RG=${RG:-rg-securehr-live}
LOC=${LOC:-centralindia}
ENVFILE=.live.env
[[ -f $ENVFILE ]] && source $ENVFILE
save() { grep -v "^$1=" $ENVFILE 2>/dev/null > $ENVFILE.tmp || true; echo "$1=$2" >> $ENVFILE.tmp; mv $ENVFILE.tmp $ENVFILE; export "$1=$2"; }
say() { printf '\n\033[1;36m▶ %s\033[0m\n' "$*"; }
ok() { printf '\033[32m✔ %s\033[0m\n' "$*"; }

[[ -z "${SUF:-}" ]] && save SUF "$(tr -dc a-z0-9 </dev/urandom | head -c5)"
TENANT=$(az account show --query tenantId -o tsv)
DOMAIN=${DOMAIN:-$(az rest --url https://graph.microsoft.com/v1.0/domains --query "value[?isDefault].id | [0]" -o tsv)}
GRAPH=00000003-0000-0000-c000-000000000000
USER_READ=e1fe6dd8-ba31-4d61-89e7-88639da4683d     # Microsoft Graph delegated permission: User.Read

out() { az deployment group show -g "$RG" -n securehr --query "properties.outputs.$1.value" -o tsv; }

roles_json() {
  python3 - <<'EOF'
import json, uuid
roles = [("HR.Employee", "Employee", "Sees the directory, their own pay and documents."),
         ("HR.Manager", "Manager", "Sees their reporting line and approves its leave."),
         ("HR.Admin.People", "HR", "Sees everyone's pay; exports payroll."),
         ("HR.Admin.System", "IT admin", "Runs the system and rotates keys; never sees pay.")]
print(json.dumps([{"allowedMemberTypes": ["User"], "displayName": d, "description": desc, "id": str(uuid.uuid5(uuid.NAMESPACE_URL, "securehr/" + v)),
                   "isEnabled": True, "value": v} for v, d, desc in roles]))
EOF
}

case "${1:-}" in
entra)
  say "App registration: SecureHR (one registration for the web app and its API)"
  APP=$(az ad app create --display-name "SecureHR (Behind the Tap)" --sign-in-audience AzureADMyOrg \
        --enable-id-token-issuance true --app-roles "$(roles_json)" --query appId -o tsv)
  save CLIENT_ID "$APP"
  OBJ=$(az ad app show --id "$APP" --query id -o tsv)
  SCOPE_ID=$(python3 -c "import uuid;print(uuid.uuid5(uuid.NAMESPACE_URL,'securehr/HR.Access'))")
  # Expose the API: api://<app id>/HR.Access, and ask for it plus Graph User.Read at sign-in.
  az rest --method PATCH --url "https://graph.microsoft.com/v1.0/applications/$OBJ" --headers Content-Type=application/json --body "$(cat <<EOF
{ "identifierUris": ["api://$APP"],
  "api": { "requestedAccessTokenVersion": 2, "oauth2PermissionScopes": [ { "id": "$SCOPE_ID", "value": "HR.Access", "type": "User", "isEnabled": true,
           "adminConsentDisplayName": "Use SecureHR", "adminConsentDescription": "Lets the SecureHR web app call the SecureHR API as you.",
           "userConsentDisplayName": "Use SecureHR", "userConsentDescription": "Lets the SecureHR web app call the SecureHR API as you." } ] },
  "requiredResourceAccess": [ { "resourceAppId": "$GRAPH", "resourceAccess": [ { "id": "$USER_READ", "type": "Scope" } ] },
                              { "resourceAppId": "$APP", "resourceAccess": [ { "id": "$SCOPE_ID", "type": "Scope" } ] } ] }
EOF
)"
  SP=$(az ad sp create --id "$APP" --query id -o tsv)
  save SP_ID "$SP"
  # Only people with an app role assignment may sign in at all: everyone else is stopped by Entra ID itself.
  az ad sp update --id "$SP" --set appRoleAssignmentRequired=true
  sleep 20
  # Admin consent, tenant-wide. (`az ad app permission admin-consent` needs a portal-only token that Cloud Shell
  # can't get, so we create the same grants directly in Microsoft Graph.)
  grant() { az rest --method POST --url https://graph.microsoft.com/v1.0/oauth2PermissionGrants --headers Content-Type=application/json \
              --body "{\"clientId\":\"$SP\",\"consentType\":\"AllPrincipals\",\"resourceId\":\"$1\",\"scope\":\"$2\"}" -o none; }
  grant "$(az ad sp show --id $GRAPH --query id -o tsv)" "openid profile offline_access User.Read"
  grant "$SP" "HR.Access"
  ok "admin consent granted: User.Read and HR.Access, for everyone in the tenant"
  ok "app $APP, roles: Employee, Manager, HR, IT admin; scope api://$APP/HR.Access"
  ;;

deploy)
  [[ -z "${CLIENT_ID:-}" ]] && { echo "Run ./scripts/azure-live.sh entra first."; exit 1; }
  say "Resource group $RG in $LOC"
  az group create -n "$RG" -l "$LOC" -o none
  say "Deploying infra/main.bicep (about 10 minutes)"
  az deployment group create -g "$RG" -n securehr -f infra/main.bicep -o none \
    -p suffix="$SUF" entraClientId="$CLIENT_ID" userDomain="$DOMAIN" frontDoor="${FRONT_DOOR:-true}"
  ok "deployed: $(az resource list -g "$RG" --query 'length(@)') resources"
  ;;

finish)
  URL=$(out webUrl); MI=$(out identityPrincipalId)
  OBJ=$(az ad app show --id "$CLIENT_ID" --query id -o tsv)
  say "Sign-in addresses: $URL"
  az ad app update --id "$CLIENT_ID" --web-redirect-uris "$URL/signin-oidc" \
    --set web.logoutUrl="$URL/signout-callback-oidc"
  say "Federated credential: the web app's managed identity is its only credential"
  az ad app federated-credential create --id "$CLIENT_ID" --parameters "$(cat <<EOF
{ "name": "securehr-managed-identity", "issuer": "https://login.microsoftonline.com/$TENANT/v2.0",
  "subject": "$MI", "audiences": ["api://AzureADTokenExchange"], "description": "SecureHR web app (user-assigned managed identity)" }
EOF
)" -o none
  ok "no client secret exists for this app"
  az ad app credential list --id "$CLIENT_ID" --query 'length(@)' -o tsv | xargs -I{} echo "  client secrets: {}"
  ;;

users)
  say "Test people at Hoysala Cycleworks (@$DOMAIN)"
  python3 - "$DOMAIN" > /tmp/shr-people.tsv <<'EOF'
import re, sys
src = open("src/SecureHR.Core/Seed.cs").read()
for m in re.finditer(r'new\((\d+), "([a-z.]+)", "([^"]+)", "([^"]+)", "([^"]+)", "[^"]+", (null|\d+), new\([^)]*\),\s*\[([^\]]*)\]', src):
    i, alias, name, title, dept, mgr, roles = m.groups()
    roles = ",".join(r.strip().replace("Roles.", "") for r in roles.split(","))
    print("\t".join([i, alias, name, title, dept, mgr, roles]))
EOF
  declare -A OID
  declare -A ROLE_ID=([Employee]=HR.Employee [Manager]=HR.Manager [HR]=HR.Admin.People [Admin]=HR.Admin.System)
  PASSFILE=$HOME/securehr-test-passwords.txt; : > "$PASSFILE"; chmod 600 "$PASSFILE"
  while IFS=$'\t' read -r i alias name title dept mgr roles; do
    pw=$(python3 -c 'import secrets; print("Shr-" + secrets.token_urlsafe(12) + "!")')   # not tr|head: SIGPIPE + pipefail would stop the script
    OID[$i]=$(az ad user create --display-name "$name" --user-principal-name "$alias@$DOMAIN" --password "$pw" \
              --force-change-password-next-sign-in false --query id -o tsv)
    az rest --method PATCH --url "https://graph.microsoft.com/v1.0/users/${OID[$i]}" --headers Content-Type=application/json \
      --body "{\"jobTitle\":\"$title\",\"department\":\"$dept\"}" -o none
    echo "$alias@$DOMAIN  $pw" >> "$PASSFILE"
    for r in ${roles//,/ }; do
      rid=$(az ad sp show --id "$SP_ID" --query "appRoles[?value=='${ROLE_ID[$r]}'].id | [0]" -o tsv)
      az rest --method POST --url "https://graph.microsoft.com/v1.0/servicePrincipals/$SP_ID/appRoleAssignedTo" --headers Content-Type=application/json \
        --body "{\"principalId\":\"${OID[$i]}\",\"resourceId\":\"$SP_ID\",\"appRoleId\":\"$rid\"}" -o none
    done
    printf '  %-16s %-26s %s\n' "$name" "$title" "$roles"
  done < /tmp/shr-people.tsv
  # Managers in Entra ID too, so Microsoft Graph's /me/manager matches the HR system.
  while IFS=$'\t' read -r i alias name title dept mgr roles; do
    [[ "$mgr" == null ]] && continue
    az rest --method PUT --url "https://graph.microsoft.com/v1.0/users/${OID[$i]}/manager/\$ref" --headers Content-Type=application/json \
      --body "{\"@odata.id\":\"https://graph.microsoft.com/v1.0/users/${OID[$mgr]}\"}" -o none
  done < /tmp/shr-people.tsv
  ok "10 people, roles assigned; passwords saved to ~/securehr-test-passwords.txt (not printed)"
  ;;

status)
  say "SecureHR"
  echo "  App (through Front Door):  $(out webUrl)"
  echo "  Container App, direct:     $(out webDirectUrl)   ← should refuse you"
  echo "  API (internal only):       $(out apiInternalFqdn)"
  az resource list -g "$RG" --query "[].{Name:name, Type:type}" -o table
  ;;

delete)
  say "Deleting $RG, the app registration and the test users"
  az group delete -n "$RG" --yes
  [[ -n "${CLIENT_ID:-}" ]] && az ad app delete --id "$CLIENT_ID" && ok "app registration deleted"
  for alias in $(grep -o '"[a-z]*\.[a-z]*", "[A-Z]' src/SecureHR.Core/Seed.cs | cut -d'"' -f2); do
    az ad user delete --id "$alias@$DOMAIN" 2>/dev/null && echo "  deleted $alias@$DOMAIN"
  done
  # Key Vault keeps deleted vaults for 7 days; purge so the name and the free quota are free again.
  az keyvault purge --name "kv-shr-$SUF" 2>/dev/null && ok "key vault purged" || true
  rm -f "$HOME/securehr-test-passwords.txt"
  echo "  resource group exists: $(az group exists -n "$RG")"
  ;;

*) sed -n '2,10p' "$0" ;;
esac
