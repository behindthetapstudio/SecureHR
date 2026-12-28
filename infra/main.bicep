// SecureHR on Azure: zero trust, free tiers wherever they exist.
//   az deployment group create -g rg-securehr-live -f infra/main.bicep -p suffix=<5 chars> entraClientId=<app id> ...
// Usually run through ./scripts/azure-live.sh deploy.

@description('Short random suffix that makes names globally unique.')
param suffix string
param location string = resourceGroup().location
@description('The SecureHR app registration (one registration for the web app and its API).')
param entraClientId string
param tenantId string = tenant().tenantId
@description('Domain of the test users, e.g. contoso.onmicrosoft.com; employee sign-in names use it.')
param userDomain string
param webImage string = 'ghcr.io/behindthetapstudio/securehr-web:latest'
param apiImage string = 'ghcr.io/behindthetapstudio/securehr-api:latest'
@secure()
@description('The payroll signing secret. Generated fresh by default; it lives only in Key Vault.')
param payrollSecret string = newGuid()
@description('Azure Front Door + WAF. Free Trial and Student subscriptions cannot create Front Door: deploy with false there.')
param frontDoor bool = true

var names = {
  id: 'id-shr-${suffix}'
  logs: 'log-shr-${suffix}'
  appi: 'appi-shr-${suffix}'
  vnet: 'vnet-shr-${suffix}'
  kv: 'kv-shr-${suffix}'
  st: 'stshr${suffix}'
  sql: 'sql-shr-${suffix}'
  cae: 'cae-shr-${suffix}'
  api: 'ca-shr-api'
  web: 'ca-shr-web'
  afd: 'afd-shr-${suffix}'
  waf: 'wafshr${suffix}'
}

// ── Identity and monitoring ─────────────────────────────────────────────────────────────────────────────────
// One user-assigned managed identity for both apps: no passwords, no keys, nothing to rotate or leak (episode 8).
resource id 'Microsoft.ManagedIdentity/userAssignedIdentities@2023-01-31' = {
  name: names.id
  location: location
}

resource logs 'Microsoft.OperationalInsights/workspaces@2023-09-01' = {
  name: names.logs
  location: location
  properties: {
    sku: { name: 'PerGB2018' }
    retentionInDays: 30
    workspaceCapping: { dailyQuotaGb: json('0.5') }   // a hard cap, so logging can never run up a bill
  }
}

resource appi 'Microsoft.Insights/components@2020-02-02' = {
  name: names.appi
  location: location
  kind: 'web'
  properties: { Application_Type: 'web', WorkspaceResourceId: logs.id }
}

// ── Network (episode 13) ────────────────────────────────────────────────────────────────────────────────────
resource vnet 'Microsoft.Network/virtualNetworks@2024-01-01' = {
  name: names.vnet
  location: location
  properties: {
    addressSpace: { addressPrefixes: [ '10.40.0.0/16' ] }
    subnets: [
      {
        name: 'apps'
        properties: {
          addressPrefix: '10.40.0.0/27'
          delegations: [ { name: 'aca', properties: { serviceName: 'Microsoft.App/environments' } } ]
        }
      }
      { name: 'private-endpoints', properties: { addressPrefix: '10.40.1.0/27' } }
    ]
  }
}

// ── Key Vault: the KEK for salaries and the payroll secret (episodes 9 and 10) ──────────────────────────────
resource kv 'Microsoft.KeyVault/vaults@2023-07-01' = {
  name: names.kv
  location: location
  properties: {
    tenantId: tenantId
    sku: { family: 'A', name: 'standard' }
    enableRbacAuthorization: true          // Entra roles, not access policies
    enableSoftDelete: true
    softDeleteRetentionInDays: 7
    publicNetworkAccess: 'Disabled'        // reachable only through the private endpoint
    networkAcls: { defaultAction: 'Deny', bypass: 'AzureServices' }
  }
}

resource kek 'Microsoft.KeyVault/vaults/keys@2023-07-01' = {
  parent: kv
  name: 'hr-fields'
  properties: {
    kty: 'RSA'
    keySize: 3072
    keyOps: [ 'wrapKey', 'unwrapKey' ]     // this key can only wrap data keys: no signing, no encrypting data
  }
}

resource payroll 'Microsoft.KeyVault/vaults/secrets@2023-07-01' = {
  parent: kv
  name: 'payroll-webhook-secret'
  properties: { value: payrollSecret }
}

// ── Storage for HR documents (episode 11) ───────────────────────────────────────────────────────────────────
resource st 'Microsoft.Storage/storageAccounts@2023-05-01' = {
  name: names.st
  location: location
  sku: { name: 'Standard_LRS' }
  kind: 'StorageV2'
  properties: {
    allowSharedKeyAccess: false            // no account keys, no SAS signed with keys: Entra only
    allowBlobPublicAccess: false
    publicNetworkAccess: 'Disabled'
    minimumTlsVersion: 'TLS1_2'
    supportsHttpsTrafficOnly: true
  }
}

resource docs 'Microsoft.Storage/storageAccounts/blobServices/containers@2023-05-01' = {
  name: '${st.name}/default/hr-documents'
}

// ── Azure SQL, free offer, Entra-only (episode 8) ───────────────────────────────────────────────────────────
resource sql 'Microsoft.Sql/servers@2023-08-01-preview' = {
  name: names.sql
  location: location
  properties: {
    minimalTlsVersion: '1.2'
    publicNetworkAccess: 'Disabled'
    administrators: {
      administratorType: 'ActiveDirectory'
      azureADOnlyAuthentication: true      // no SQL logins, no sa password to steal
      principalType: 'Application'
      login: id.name
      sid: id.properties.clientId
      tenantId: tenantId
    }
  }
}

resource db 'Microsoft.Sql/servers/databases@2023-08-01-preview' = {
  parent: sql
  name: 'hr'
  location: location
  sku: { name: 'GP_S_Gen5', tier: 'GeneralPurpose', family: 'Gen5', capacity: 2 }
  properties: {
    useFreeLimit: true                     // the free offer: 100,000 vCore seconds a month
    freeLimitExhaustionBehavior: 'AutoPause'
    autoPauseDelay: 60
    minCapacity: json('0.5')
  }
}

// ── Private endpoints and private DNS (episode 13) ──────────────────────────────────────────────────────────
var privateLinks = [
  { name: 'kv', target: kv.id, group: 'vault', zone: 'privatelink.vaultcore.azure.net' }
  { name: 'blob', target: st.id, group: 'blob', zone: 'privatelink.blob.${environment().suffixes.storage}' }
  { name: 'sql', target: sql.id, group: 'sqlServer', zone: 'privatelink${environment().suffixes.sqlServerHostname}' }
]

resource zones 'Microsoft.Network/privateDnsZones@2020-06-01' = [for l in privateLinks: {
  name: l.zone
  location: 'global'
}]

resource zoneLinks 'Microsoft.Network/privateDnsZones/virtualNetworkLinks@2020-06-01' = [for (l, i) in privateLinks: {
  parent: zones[i]
  name: 'link-${suffix}'
  location: 'global'
  properties: { virtualNetwork: { id: vnet.id }, registrationEnabled: false }
}]

resource endpoints 'Microsoft.Network/privateEndpoints@2024-01-01' = [for l in privateLinks: {
  name: 'pe-${l.name}-${suffix}'
  location: location
  properties: {
    subnet: { id: vnet.properties.subnets[1].id }
    privateLinkServiceConnections: [ { name: l.name, properties: { privateLinkServiceId: l.target, groupIds: [ l.group ] } } ]
  }
}]

resource endpointDns 'Microsoft.Network/privateEndpoints/privateDnsZoneGroups@2024-01-01' = [for (l, i) in privateLinks: {
  parent: endpoints[i]
  name: 'default'
  properties: { privateDnsZoneConfigs: [ { name: l.name, properties: { privateDnsZoneId: zones[i].id } } ] }
}]

// ── Roles: exactly what the app needs, nothing more ─────────────────────────────────────────────────────────
var roles = [
  { scope: 'kv', role: '14b46e9e-c2b7-41b4-b07b-48a6ebf60603' }   // Key Vault Crypto Officer: wrap, unwrap, rotate
  { scope: 'kv', role: '4633458b-17de-408a-b874-0445c86b69e6' }   // Key Vault Secrets User: read the payroll secret
  { scope: 'st', role: 'ba92f5b4-2d11-453d-a403-e96b0029c9fe' }   // Storage Blob Data Contributor
]

resource kvRoles 'Microsoft.Authorization/roleAssignments@2022-04-01' = [for r in filter(roles, x => x.scope == 'kv'): {
  scope: kv
  name: guid(kv.id, id.id, r.role)
  properties: { roleDefinitionId: subscriptionResourceId('Microsoft.Authorization/roleDefinitions', r.role), principalId: id.properties.principalId, principalType: 'ServicePrincipal' }
}]

resource stRoles 'Microsoft.Authorization/roleAssignments@2022-04-01' = [for r in filter(roles, x => x.scope == 'st'): {
  scope: st
  name: guid(st.id, id.id, r.role)
  properties: { roleDefinitionId: subscriptionResourceId('Microsoft.Authorization/roleDefinitions', r.role), principalId: id.properties.principalId, principalType: 'ServicePrincipal' }
}]

// ── Container Apps: the web app is public (behind Front Door), the API is internal only ──────────────────────
resource cae 'Microsoft.App/managedEnvironments@2024-03-01' = {
  name: names.cae
  location: location
  properties: {
    workloadProfiles: [ { name: 'Consumption', workloadProfileType: 'Consumption' } ]
    vnetConfiguration: { infrastructureSubnetId: vnet.properties.subnets[0].id, internal: false }
    appLogsConfiguration: {
      destination: 'log-analytics'
      logAnalyticsConfiguration: { customerId: logs.properties.customerId, sharedKey: logs.listKeys().primarySharedKey }
    }
  }
}

var common = [
  { name: 'AZURE_CLIENT_ID', value: id.properties.clientId }
  { name: 'AzureAd__TenantId', value: tenantId }
  { name: 'AzureAd__ClientId', value: entraClientId }
  { name: 'Seed__Domain', value: userDomain }
  { name: 'APPLICATIONINSIGHTS_CONNECTION_STRING', value: appi.properties.ConnectionString }
]

resource api 'Microsoft.App/containerApps@2024-03-01' = {
  name: names.api
  location: location
  identity: { type: 'UserAssigned', userAssignedIdentities: { '${id.id}': {} } }
  dependsOn: [ kvRoles, stRoles, endpointDns, zoneLinks, db, docs ]
  properties: {
    environmentId: cae.id
    workloadProfileName: 'Consumption'
    configuration: {
      ingress: { external: false, targetPort: 8080, transport: 'auto', allowInsecure: false }   // not on the internet at all
      secrets: [ { name: 'payroll-webhook-secret', keyVaultUrl: payroll.properties.secretUri, identity: id.id } ]   // a Key Vault reference
    }
    template: {
      containers: [ {
        name: 'api'
        image: apiImage
        resources: { cpu: json('0.5'), memory: '1Gi' }
        env: concat(common, [
          // No AzureAd__Audience: v2 access tokens carry the bare client id as 'aud', and Microsoft.Identity.Web
          // accepts both that and api://<client id> when no audience is set (found in episode 17: IDX10214).
          { name: 'Sql__ConnectionString', value: 'Server=tcp:${sql.properties.fullyQualifiedDomainName},1433;Database=hr;Authentication=Active Directory Managed Identity;User Id=${id.properties.clientId};Encrypt=True;' }
          { name: 'KeyVault__Uri', value: kv.properties.vaultUri }
          { name: 'Storage__BlobEndpoint', value: st.properties.primaryEndpoints.blob }
          { name: 'Payroll__WebhookSecret', secretRef: 'payroll-webhook-secret' }
        ])
        probes: [ { type: 'Readiness', httpGet: { path: '/healthz', port: 8080 } } ]
      } ]
      scale: { minReplicas: 1, maxReplicas: 1 }
    }
  }
}

resource afd 'Microsoft.Cdn/profiles@2024-02-01' = if (frontDoor) {
  name: names.afd
  location: 'global'
  sku: { name: 'Standard_AzureFrontDoor' }
}

resource web 'Microsoft.App/containerApps@2024-03-01' = {
  name: names.web
  location: location
  identity: { type: 'UserAssigned', userAssignedIdentities: { '${id.id}': {} } }
  properties: {
    environmentId: cae.id
    workloadProfileName: 'Consumption'
    configuration: { ingress: { external: true, targetPort: 8080, transport: 'auto', allowInsecure: false } }
    template: {
      containers: [ {
        name: 'web'
        image: webImage
        resources: { cpu: json('0.5'), memory: '1Gi' }
        env: concat(common, [
          { name: 'HrApi__BaseUrl', value: 'https://${api.properties.configuration.ingress.fqdn}' }
          { name: 'HrApi__Scope', value: 'api://${entraClientId}/HR.Access' }
          // Episode 8: the web app proves who it is to Entra ID with its managed identity (a federated credential
          // on the app registration). No client secret exists anywhere.
          { name: 'AzureAd__Prompt', value: 'select_account' }   // always show the account picker (demo with several test people)
          { name: 'AzureAd__ClientCredentials__0__SourceType', value: 'SignedAssertionFromManagedIdentity' }
          { name: 'AzureAd__ClientCredentials__0__ManagedIdentityClientId', value: id.properties.clientId }
          { name: 'FrontDoor__Id', value: frontDoor ? afd!.properties.frontDoorId : '' }
        ])
        probes: [ { type: 'Readiness', httpGet: { path: '/healthz', port: 8080 } } ]
      } ]
      scale: { minReplicas: 1, maxReplicas: 1 }
    }
  }
}

// ── Front Door with a WAF in front of the web app (episode 14) ──────────────────────────────────────────────
resource endpoint 'Microsoft.Cdn/profiles/afdEndpoints@2024-02-01' = if (frontDoor) {
  parent: afd
  name: 'securehr-${suffix}'
  location: 'global'
  properties: { enabledState: 'Enabled' }
}

resource origins 'Microsoft.Cdn/profiles/originGroups@2024-02-01' = if (frontDoor) {
  parent: afd
  name: 'web'
  properties: {
    loadBalancingSettings: { sampleSize: 4, successfulSamplesRequired: 3, additionalLatencyInMilliseconds: 50 }
    healthProbeSettings: { probePath: '/healthz', probeRequestType: 'GET', probeProtocol: 'Https', probeIntervalInSeconds: 120 }
  }
}

resource origin 'Microsoft.Cdn/profiles/originGroups/origins@2024-02-01' = if (frontDoor) {
  parent: origins
  name: 'container-app'
  properties: {
    hostName: web.properties.configuration.ingress.fqdn
    originHostHeader: web.properties.configuration.ingress.fqdn
    httpsPort: 443
    priority: 1
    weight: 1000
    enforceCertificateNameCheck: true
  }
}

resource route 'Microsoft.Cdn/profiles/afdEndpoints/routes@2024-02-01' = if (frontDoor) {
  parent: endpoint
  name: 'all'
  dependsOn: [ origin ]
  properties: {
    originGroup: { id: origins.id }
    supportedProtocols: [ 'Http', 'Https' ]
    patternsToMatch: [ '/*' ]
    forwardingProtocol: 'HttpsOnly'
    httpsRedirect: 'Enabled'
    linkToDefaultDomain: 'Enabled'
  }
}

resource waf 'Microsoft.Network/FrontDoorWebApplicationFirewallPolicies@2024-02-01' = if (frontDoor) {
  name: names.waf
  location: 'global'
  sku: { name: 'Standard_AzureFrontDoor' }
  properties: {
    policySettings: { enabledState: 'Enabled', mode: 'Prevention', customBlockResponseStatusCode: 403 }
    customRules: {
      rules: [
        {
          name: 'SlowDownSignInFloods'   // more than 100 requests a minute from one address: blocked for that minute
          priority: 10
          ruleType: 'RateLimitRule'
          rateLimitDurationInMinutes: 1
          rateLimitThreshold: 100
          action: 'Block'
          matchConditions: [ { matchVariable: 'RequestUri', operator: 'Contains', matchValue: [ '/' ] } ]
        }
        {
          name: 'BlockScriptInQueryString'
          priority: 20
          ruleType: 'MatchRule'
          action: 'Block'
          matchConditions: [ { matchVariable: 'QueryString', operator: 'Contains', transforms: [ 'Lowercase', 'UrlDecode' ], matchValue: [ '<script' ] } ]
        }
      ]
    }
  }
}

resource security 'Microsoft.Cdn/profiles/securityPolicies@2024-02-01' = if (frontDoor) {
  parent: afd
  name: 'waf'
  properties: {
    parameters: {
      type: 'WebApplicationFirewall'
      wafPolicy: { id: waf.id }
      associations: [ { domains: [ { id: endpoint.id } ], patternsToMatch: [ '/*' ] } ]
    }
  }
}

// ── Guardrails: Azure Policy on this resource group (episode 15) ────────────────────────────────────────────
var policies = [
  { name: 'storage-no-public', id: 'b2982f36-99f2-4db5-8eff-283140c09693', effect: 'Deny' }    // Storage accounts should disable public network access
  { name: 'kv-no-public', id: '405c5871-3e91-4644-8a63-58e19d68ff5b', effect: 'Audit' }        // Key Vault should disable public network access
  { name: 'sql-entra-only', id: 'b3a22bc9-66de-45fb-98fa-00f5df42f41a', effect: 'Audit' }      // SQL Database: Entra-only authentication
  { name: 'aca-https-only', id: '0e80e269-43a4-4ae9-b5bc-178126b8a5cb', effect: 'Audit' }      // Container Apps only over HTTPS
]

resource assignments 'Microsoft.Authorization/policyAssignments@2024-04-01' = [for p in policies: {
  name: 'shr-${p.name}'
  properties: {
    displayName: 'SecureHR: ${p.name}'
    policyDefinitionId: tenantResourceId('Microsoft.Authorization/policyDefinitions', p.id)
    parameters: { effect: { value: p.effect } }
  }
}]

// ── An alert: someone keeps getting refused pay data (episode 16) ───────────────────────────────────────────
resource alert 'Microsoft.Insights/scheduledQueryRules@2023-03-15-preview' = {
  name: 'shr-repeated-pay-denials'
  location: location
  properties: {
    displayName: 'SecureHR: repeated pay access denials'
    description: 'One person was refused pay data more than 3 times in 15 minutes.'
    severity: 2
    enabled: true
    scopes: [ logs.id ]
    evaluationFrequency: 'PT5M'
    windowSize: 'PT15M'
    criteria: {
      allOf: [ {
        query: 'AppTraces | where Properties.AuditAction == "ViewPay" and Properties.Outcome == "denied" | summarize Denials = count() by Actor = tostring(Properties.Actor)'
        timeAggregation: 'Total'
        metricMeasureColumn: 'Denials'
        dimensions: [ { name: 'Actor', operator: 'Include', values: [ '*' ] } ]
        operator: 'GreaterThan'
        threshold: 3
        failingPeriods: { numberOfEvaluationPeriods: 1, minFailingPeriodsToAlert: 1 }
      } ]
    }
  }
}

output webUrl string = frontDoor ? 'https://${endpoint!.properties.hostName}' : 'https://${web.properties.configuration.ingress.fqdn}'
output webDirectUrl string = 'https://${web.properties.configuration.ingress.fqdn}'
output apiInternalFqdn string = api.properties.configuration.ingress.fqdn
output identityPrincipalId string = id.properties.principalId
output identityClientId string = id.properties.clientId
output frontDoorId string = frontDoor ? afd!.properties.frontDoorId : ''
output workspaceId string = logs.properties.customerId
