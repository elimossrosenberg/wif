# Microsoft Azure → OpenAI Workload Identity Federation (Functions & AKS, App-Only Entra Flow)

A complete, sanitized end-to-end guide and cryptographic deep dive for authenticating **both Azure Functions and Azure Kubernetes Service (AKS)** workloads to the **OpenAI API** with **zero static OpenAI API keys** and **zero Azure client secrets** — through a **single Microsoft Entra ID Workload Identity Provider** that strictly enforces:

- **App-only tokens:** `idtyp == "app"` (rejects all delegated/human user tokens)
- **Pinned audience:** `aud == <AUDIENCE_APP_UUID>` (matches the Entra Application Client ID)
- **Entra App Role enforcement:** `roles` contains `"OpenAI.Invoke"` (enforced by **both** Microsoft Entra ID and OpenAI CEL rules)

> **Redaction legend:** Real UUIDs, key IDs, subscription/tenant IDs, cluster GUIDs, resource names, and OpenAI account IDs have been replaced with `<PLACEHOLDER>` / `***` markers.
> *(Looking for the AKS-only version? See [AKS_WIF.MD](./AKS_WIF.MD).)*

---

## Architecture Comparison: Two Azure Paths, One Entra Trust Model

Both Azure workloads share the **exact same Entra Audience App (`openai-wif-audience`)**, the **exact same Managed Identity (`id-openai-wif`)**, the **exact same custom Entra App Role (`OpenAI.Invoke`)**, and the **exact same single OpenAI Workload Identity Provider (`idp_************************`)**.

### Path A — Azure Functions (Managed Identity → Entra App-Only → OpenAI)

```mermaid
flowchart LR
    F["Azure Function App\n(Flex Consumption + UserAssigned MI)"]
    S["Azure Local MSI Sidecar\n(IDENTITY_ENDPOINT)"]
    E["Microsoft Entra ID\n(login.microsoftonline.com/<TENANT_UUID>/v2.0)"]
    O["OpenAI Token Exchange\n(auth.openai.com/oauth/token)"]
    A["OpenAI API\n(api.openai.com/v1/*)"]

    F -- "1. GET token for\nresource=<AUDIENCE_APP_UUID>" --> S
    S -- "2. Attest workload identity\n(id-openai-wif)" --> E
    E -- "3. Verify OpenAI.Invoke role &\nsign RS256 JWT (idtyp=app)" --> F
    F -- "4. POST token-exchange\n(subject_token=Entra JWT)" --> O
    O -. "5. Fetch Entra public RSA key\nmatching header kid via JWKS" .-> E
    O -- "6. Verify RS256, aud, idtyp=app,\nCEL roles -> 1-hr Bearer token" --> F
    F -- "7. Call OpenAI API" --> A
```

### Path B — Azure Kubernetes Service (AKS Pod → Entra App-Only → OpenAI)

```mermaid
flowchart LR
    P["AKS Pod\n(ServiceAccount: default/openai-wif)"]
    K["AKS OIDC Issuer\n(*.oic.prod-aks.azure.com)"]
    E["Microsoft Entra ID\n(login.microsoftonline.com/<TENANT_UUID>/v2.0)"]
    O["OpenAI Token Exchange\n(auth.openai.com/oauth/token)"]
    A["OpenAI API\n(api.openai.com/v1/*)"]

    P -- "1. Projected K8s JWT\n(aud: api://AzureADTokenExchange)" --> E
    E -. "2. Verify K8s JWT via\nAKS OIDC Discovery + FIC" .-> K
    E -- "3. Verify OpenAI.Invoke role &\nsign RS256 JWT (idtyp=app)" --> P
    P -- "4. POST token-exchange\n(subject_token=Entra JWT)" --> O
    O -. "5. Fetch Entra public RSA key\nmatching header kid via JWKS" .-> E
    O -- "6. Verify RS256, aud, idtyp=app,\nCEL roles -> 1-hr Bearer token" --> P
    P -- "7. Call OpenAI API" --> A
```

### Side-by-Side Summary

| Dimension | Path A: Azure Functions | Path B: AKS (Workload Identity) |
| :--- | :--- | :--- |
| **How the workload proves itself to Entra** | Local Azure MSI sidecar (`IDENTITY_ENDPOINT` + `IDENTITY_HEADER`) | Projected Kubernetes OIDC JWT (`AZURE_FEDERATED_TOKEN_FILE`) + Federated Identity Credential |
| **Token endpoint called by workload** | Local `IDENTITY_ENDPOINT?api-version=2019-08-01&resource=<AUDIENCE_APP_UUID>` | `POST https://login.microsoftonline.com/<TENANT_UUID>/oauth2/v2.0/token` (`client_credentials` + `jwt-bearer`) |
| **Entra JWT claims minted** | `aud=<AUDIENCE_APP_UUID>`, `idtyp="app"`, `roles=["OpenAI.Invoke"]`, `sub`, `azp`, `tid` | Identical: `aud=<AUDIENCE_APP_UUID>`, `idtyp="app"`, `roles=["OpenAI.Invoke"]`, `sub`, `azp`, `tid` |
| **OpenAI Provider & Mapping** | **Shared** single Entra IdP (`idp_************************`) | **Shared** single Entra IdP (`idp_************************`) |
| **Idle cost** | ~$0 (Flex Consumption scales to zero) | ~$0.04/hr for 1x `Standard_B2s` node ($0 when `az aks stop`ped) |

---

# Part 1: Shared Foundation (Entra ID, Custom App Role, `idtyp`, Managed Identity)

Complete these 3 steps once — both Azure Functions (Part 2) and AKS (Part 3) reuse the exact same Entra identity and role.

## Step 1 — Install CLI Tools & Sign In to Azure

```bash
# macOS (Homebrew)
brew install azure-cli kubernetes-cli

# Sign in and select your subscription
az login
az account show --query "{subscription:name, subscriptionId:id, tenantId:tenantId}" -o json
```

Record your values:
- `<SUBSCRIPTION_UUID>`
- `<TENANT_UUID>`
- `<REGION>` (e.g., `eastus2`)

---

## Step 2 — Create the Entra Audience App, `OpenAI.Invoke` Role & `idtyp` Optional Claim

1. Create `entra-app-roles.json` defining an **application-only** Entra App Role (`allowedMemberTypes: ["Application"]` ensures Entra never issues this role in delegated human user tokens):

   ```json
   [
     {
       "allowedMemberTypes": ["Application"],
       "description": "Allows assigned Azure managed identities to request tokens for OpenAI Workload Identity Federation.",
       "displayName": "OpenAI WIF Invoke",
       "id": "<APP_ROLE_UUID>",
       "isEnabled": true,
       "value": "OpenAI.Invoke"
     }
   ]
   ```

2. Create the Entra Application Registration and Service Principal:

   ```bash
   # Returns: appId = <AUDIENCE_APP_UUID>, id = <AUDIENCE_APP_OBJECT_UUID>
   az ad app create \
     --display-name openai-wif-audience \
     --sign-in-audience AzureADMyOrg \
     --app-roles @entra-app-roles.json \
     -o json

   # Returns: id = <AUDIENCE_SP_OBJECT_UUID>
   az ad sp create --id <AUDIENCE_APP_UUID> -o json
   ```

3. Patch the Entra App Registration via Microsoft Graph to:
   - Set its Application ID URI (`api://<AUDIENCE_APP_UUID>`)
   - Enable **v2.0** access tokens (`requestedAccessTokenVersion: 2`, emitting `https://login.microsoftonline.com/<TENANT_UUID>/v2.0` as `iss` and `<AUDIENCE_APP_UUID>` as `aud`)
   - Enable the **`idtyp`** optional claim on access tokens (equivalent to **Entra Admin Center → App registration → Token configuration → Add optional claim → Access → `idtyp`**) so every app-only access token explicitly includes `"idtyp": "app"`

   ```bash
   cat <<'EOF' > entra-app-patch.json
   {
     "identifierUris": [
       "api://<AUDIENCE_APP_UUID>"
     ],
     "api": {
       "requestedAccessTokenVersion": 2
     },
     "optionalClaims": {
       "accessToken": [
         {
           "name": "idtyp",
           "essential": false
         }
       ]
     }
   }
   EOF

   az rest --method PATCH \
     --uri "https://graph.microsoft.com/v1.0/applications/<AUDIENCE_APP_OBJECT_UUID>" \
     --headers "Content-Type=application/json" \
     --body @entra-app-patch.json
   ```

---

## Step 3 — Create Resource Group, Managed Identity & Assign the Entra App Role

1. Create the Resource Group and User-Assigned Managed Identity:

   ```bash
   az group create --name rg-openai-wif --location <REGION>

   # Returns:
   #   id          = <MANAGED_IDENTITY_RESOURCE_ID>
   #   clientId    = <MANAGED_IDENTITY_CLIENT_UUID>
   #   principalId = <MANAGED_IDENTITY_PRINCIPAL_UUID>
   az identity create \
     --name id-openai-wif \
     --resource-group rg-openai-wif \
     --location <REGION> \
     -o json
   ```

2. Assign the **`OpenAI.Invoke`** role to `id-openai-wif`, and enforce `appRoleAssignmentRequired: true` on `openai-wif-audience` so Microsoft Entra ID itself rejects any identity that hasn't been granted the role:

   ```bash
   cat <<'EOF' > role-assign.json
   {
     "principalId": "<MANAGED_IDENTITY_PRINCIPAL_UUID>",
     "resourceId": "<AUDIENCE_SP_OBJECT_UUID>",
     "appRoleId": "<APP_ROLE_UUID>"
   }
   EOF

   az rest --method POST \
     --uri "https://graph.microsoft.com/v1.0/servicePrincipals/<AUDIENCE_SP_OBJECT_UUID>/appRoleAssignedTo" \
     --headers "Content-Type=application/json" \
     --body @role-assign.json

   az rest --method PATCH \
     --uri "https://graph.microsoft.com/v1.0/servicePrincipals/<AUDIENCE_SP_OBJECT_UUID>" \
     --headers "Content-Type=application/json" \
     --body '{"appRoleAssignmentRequired": true}'
   ```

---

# Part 2: Path A — Azure Functions Setup (Flex Consumption)

> **Why Flex Consumption?** Serverless Linux Functions (Node.js 22) scales to zero (~$0 idle cost), works immediately even on fresh Azure subscriptions whose dedicated App Service Plan VM quota starts at `0`, and uses the same `IDENTITY_ENDPOINT` / `IDENTITY_HEADER` Managed Identity sidecar as App Service.

## A1 — Create Storage Account & Flex Consumption Function App

```bash
az provider register --namespace Microsoft.Storage --wait

az storage account create \
  --name <STORAGE_ACCOUNT_NAME> \
  --resource-group rg-openai-wif \
  --location <REGION> \
  --sku Standard_LRS \
  --kind StorageV2

az functionapp create \
  --name <FUNCTION_APP_NAME> \
  --resource-group rg-openai-wif \
  --storage-account <STORAGE_ACCOUNT_NAME> \
  --flexconsumption-location <REGION> \
  --runtime node \
  --runtime-version 22 \
  --disable-app-insights true

# Attach User-Assigned Managed Identity (sets ARM identity.type = UserAssigned)
az functionapp identity assign \
  --name <FUNCTION_APP_NAME> \
  --resource-group rg-openai-wif \
  --identities "<MANAGED_IDENTITY_RESOURCE_ID>"

# Configure target Entra audience (bare App Client ID GUID) and Managed Identity client ID
az functionapp config appsettings set \
  --name <FUNCTION_APP_NAME> \
  --resource-group rg-openai-wif \
  --settings \
    AZURE_AUDIENCE="<AUDIENCE_APP_UUID>" \
    AZURE_CLIENT_ID="<MANAGED_IDENTITY_CLIENT_UUID>"

# Enforce HTTPS only
az functionapp update \
  --name <FUNCTION_APP_NAME> \
  --resource-group rg-openai-wif \
  --set httpsOnly=true
```

> **Important MSI Caching Tip:** Always configure `optionalClaims` (`idtyp`) in Step 2 **before** minting your first MSI token, and pass the bare Application Client ID (`<AUDIENCE_APP_UUID>`) as `AZURE_AUDIENCE`. Azure's local MSI sidecar caches tokens per exact `resource` string on the host even across app restarts — if you add `idtyp` *after* minting a token for `api://<AUDIENCE_APP_UUID>`, switching `resource` to `<AUDIENCE_APP_UUID>` immediately fetches a fresh token carrying `"idtyp": "app"`.

## A2 — Deploy the Node.js v4 Function App

Deploy a Node.js v4 Azure Functions app (`@azure/functions`) exposing 4 endpoints:
- `GET /api/health` (`anonymous`) — Basic config status (no secrets/tokens).
- `GET /api/claims` (`function` key) — Requests a live Entra JWT from `${IDENTITY_ENDPOINT}?api-version=2019-08-01&resource=${AZURE_AUDIENCE}&client_id=${AZURE_CLIENT_ID}` with `X-IDENTITY-HEADER: ${IDENTITY_HEADER}` and returns its decoded header & claims.
- `POST /api/exchange` (`function` key) — Exchanges that Entra JWT at `https://auth.openai.com/oauth/token` for a 1-hour OpenAI Bearer token.
- `POST /api/test-openai` (`function` key) — Performs the exchange and calls `GET /v1/models` (or `POST /v1/responses` when `{"prompt": "..."}` is sent).

```bash
npm install --no-audit --no-fund
zip -qr func.zip host.json package.json package-lock.json src node_modules

az functionapp deployment source config-zip \
  --name <FUNCTION_APP_NAME> \
  --resource-group rg-openai-wif \
  --src func.zip \
  --build-remote false
```

Inspect the live Entra JWT minted by the Function App:
```bash
FUNC_KEY=$(az functionapp keys list \
  --name <FUNCTION_APP_NAME> \
  --resource-group rg-openai-wif \
  --query functionKeys.default -o tsv)

curl -sS -H "x-functions-key: $FUNC_KEY" \
  "https://<FUNCTION_APP_NAME>.azurewebsites.net/api/claims" | jq '.claims | {iss, aud, idtyp, roles, sub, azp, tid, ver}'
```

---

# Part 3: Path B — AKS Setup (Minimalist Cluster + Azure Workload Identity)

## B1 — Register Providers & Create a Minimalist AKS Cluster

```bash
az provider register --namespace Microsoft.Compute --wait
az provider register --namespace Microsoft.Network --wait
az provider register --namespace Microsoft.ContainerService --wait

# Verify VM vCPU quota (e.g., Standard_B2s)
az vm list-usage --location <REGION> \
  --query "[?limit!='0' && (contains(name.value, 'cores') || contains(name.value, 'BSFamily'))].{name:name.value, current:currentValue, limit:limit}" \
  -o table

# Create free-tier, 1-node AKS cluster with OIDC issuer + Workload Identity enabled
az aks create \
  --resource-group rg-openai-wif \
  --name aks-openai-wif \
  --location <REGION> \
  --tier free \
  --node-count 1 \
  --node-vm-size Standard_B2s \
  --enable-oidc-issuer \
  --enable-workload-identity \
  --no-ssh-key \
  --query "{name:name, oidcIssuerUrl:oidcIssuerProfile.issuerUrl}" \
  -o json
```

Record the returned cluster OIDC Issuer URL:
```text
<AKS_OIDC_ISSUER_URL> = https://<REGION>.oic.prod-aks.azure.com/<TENANT_UUID>/<AKS_CLUSTER_UUID>/
```

Fetch kubeconfig credentials:
```bash
az aks get-credentials \
  --resource-group rg-openai-wif \
  --name aks-openai-wif \
  --overwrite-existing
```

## B2 — Federate the AKS ServiceAccount onto `id-openai-wif`

Tell Microsoft Entra ID to trust projected Kubernetes tokens from your AKS cluster for `ServiceAccount/openai-wif` in namespace `default`:

```bash
az identity federated-credential create \
  --name aks-openai-wif-fic \
  --identity-name id-openai-wif \
  --resource-group rg-openai-wif \
  --issuer "<AKS_OIDC_ISSUER_URL>" \
  --subject "system:serviceaccount:default:openai-wif" \
  --audience "api://AzureADTokenExchange"
```

## B3 — Deploy the AKS Workload Identity Pod

Save `aks-entra-pod.yaml`. The AKS Workload Identity mutating webhook sees the ServiceAccount annotation and Pod label and automatically injects `AZURE_CLIENT_ID`, `AZURE_TENANT_ID`, `AZURE_AUTHORITY_HOST`, and `AZURE_FEDERATED_TOKEN_FILE`:

```yaml
apiVersion: v1
kind: ServiceAccount
metadata:
  name: openai-wif
  namespace: default
  annotations:
    azure.workload.identity/client-id: "<MANAGED_IDENTITY_CLIENT_UUID>"
---
apiVersion: v1
kind: Pod
metadata:
  name: openai-wif-entra-demo
  namespace: default
  labels:
    azure.workload.identity/use: "true"
spec:
  serviceAccountName: openai-wif
  containers:
    - name: demo
      image: node:22-alpine
      command: ["sh", "-c", "sleep infinity"]
      resources:
        requests:
          cpu: 50m
          memory: 64Mi
        limits:
          cpu: 200m
          memory: 128Mi
```

Apply and verify the live Entra app-only JWT minted from inside the pod:
```bash
kubectl apply -f aks-entra-pod.yaml
kubectl wait --for=condition=Ready pod/openai-wif-entra-demo --timeout=120s

kubectl exec pod/openai-wif-entra-demo -- node -e '
(async () => {
  const fs = require("fs");
  const assertion = fs.readFileSync(process.env.AZURE_FEDERATED_TOKEN_FILE, "utf8").trim();
  const resp = await fetch(`${process.env.AZURE_AUTHORITY_HOST}${process.env.AZURE_TENANT_ID}/oauth2/v2.0/token`, {
    method: "POST",
    headers: { "Content-Type": "application/x-www-form-urlencoded" },
    body: new URLSearchParams({
      client_id: process.env.AZURE_CLIENT_ID,
      scope: "api://<AUDIENCE_APP_UUID>/.default",
      client_assertion_type: "urn:ietf:params:oauth:client-assertion-type:jwt-bearer",
      client_assertion: assertion,
      grant_type: "client_credentials"
    })
  });
  const data = await resp.json();
  const claims = JSON.parse(Buffer.from(data.access_token.split(".")[1], "base64url").toString());
  console.log(JSON.stringify({ iss: claims.iss, aud: claims.aud, idtyp: claims.idtyp, roles: claims.roles, sub: claims.sub, azp: claims.azp, tid: claims.tid, ver: claims.ver }, null, 2));
})();
'
```

Both Path A (Functions) and Path B (AKS) now produce the **exact same Entra v2.0 app-only JWT claims**:
```json
{
  "iss": "https://login.microsoftonline.com/<TENANT_UUID>/v2.0",
  "aud": "<AUDIENCE_APP_UUID>",
  "idtyp": "app",
  "roles": ["OpenAI.Invoke"],
  "sub": "<MANAGED_IDENTITY_PRINCIPAL_UUID>",
  "azp": "<MANAGED_IDENTITY_CLIENT_UUID>",
  "tid": "<TENANT_UUID>",
  "ver": "2.0"
}
```

---

# Part 4: Shared OpenAI Platform Configuration (One Entra IdP for Both)

1. **Create a Project & Service Account** in OpenAI Platform:
   - Project ID: `proj_************************`
   - Service Account ID: `user-************************`

2. **Create ONE Workload Identity Provider** (**Organization Settings → Security → Workload Identity Provider → Create provider**):
   - **Name:** `<PROVIDER_NAME>`
   - **OIDC Issuer URL:** `https://login.microsoftonline.com/<TENANT_UUID>/v2.0`
   - **Audience:** `<AUDIENCE_APP_UUID>` *(bare Entra Application Client ID GUID)*
   - **JWKS source:** `OIDC discovery` *(default — no manual JWKS upload needed)*
   - **Attribute transformations → + Add** *(evaluates array membership on `roles` via CEL)*:
     - Left (`openai.`): `has_invoke_role`
     - Right (CEL): `'OpenAI.Invoke' in assertion.roles ? 'true' : 'false'`
   - Save and record the Provider ID: `idp_************************`.

3. **Create a Service Account Mapping** (click directly on `<PROVIDER_NAME>` → **+ Create mapping**):
   - **Name:** `azure-entra-app-only`
   - **Project:** `<OPENAI_PROJECT_NAME>` (`proj_************************`)
   - **Service account:** `<OPENAI_SERVICE_ACCOUNT_NAME>` (`user-************************`)
   - **Permissions:** Leave blank (`All`) or restrict to specific OpenAI API scopes.
   - **Claim Key / Value rows:**

     | Claim Key | Expected Value | Purpose |
     | :--- | :--- | :--- |
     | `idtyp` | `app` | Strictly requires an Entra **app-only** token (rejects user/delegated tokens) |
     | `openai.has_invoke_role` | `true` | Requires `roles` array to contain `OpenAI.Invoke` |
     | `tid` | `<TENANT_UUID>` | Pins to your Entra tenant |
     | `sub` | `<MANAGED_IDENTITY_PRINCIPAL_UUID>` | *(Optional)* Pins to `id-openai-wif`'s principal ID |
     | `azp` | `<MANAGED_IDENTITY_CLIENT_UUID>` | *(Optional)* Pins to `id-openai-wif`'s client ID (v2.0 equivalent of `appid`) |

---

# Part 5: End-to-End Verification & Cleanup

## Verify Path A — Azure Functions

Save the non-secret OpenAI identifiers onto the Function App and run `/api/exchange` + `/api/test-openai`:

```bash
az functionapp config appsettings set \
  --name <FUNCTION_APP_NAME> \
  --resource-group rg-openai-wif \
  --settings \
    OPENAI_IDENTITY_PROVIDER_ID="idp_************************" \
    OPENAI_PROJECT_ID="proj_************************" \
    OPENAI_SERVICE_ACCOUNT_ID="user-************************"

# 1. Verify OAuth 2.0 Token Exchange (200 OK, token_type: Bearer, expires_in: 3600)
curl -sS -X POST \
  -H "x-functions-key: $FUNC_KEY" \
  -H "Content-Type: application/json" \
  -d '{}' \
  "https://<FUNCTION_APP_NAME>.azurewebsites.net/api/exchange" | jq

# 2. Verify live OpenAI API call via federated Bearer token (GET /v1/models)
curl -sS -X POST \
  -H "x-functions-key: $FUNC_KEY" \
  -H "Content-Type: application/json" \
  -d '{}' \
  "https://<FUNCTION_APP_NAME>.azurewebsites.net/api/test-openai" | jq
```

## Verify Path B — AKS Pod

Run the full **AKS K8s token → Entra app-only JWT → OpenAI 1-hour Bearer token → `GET /v1/models`** chain from inside `pod/openai-wif-entra-demo`:

```bash
kubectl exec pod/openai-wif-entra-demo -- node -e '
(async () => {
  const fs = require("fs");
  const k8sAssertion = fs.readFileSync(process.env.AZURE_FEDERATED_TOKEN_FILE, "utf8").trim();

  // Hop 1: AKS projected token -> Microsoft Entra ID app-only JWT
  const entraResp = await fetch(`${process.env.AZURE_AUTHORITY_HOST}${process.env.AZURE_TENANT_ID}/oauth2/v2.0/token`, {
    method: "POST",
    headers: { "Content-Type": "application/x-www-form-urlencoded" },
    body: new URLSearchParams({
      client_id: process.env.AZURE_CLIENT_ID,
      scope: "api://<AUDIENCE_APP_UUID>/.default",
      client_assertion_type: "urn:ietf:params:oauth:client-assertion-type:jwt-bearer",
      client_assertion: k8sAssertion,
      grant_type: "client_credentials"
    })
  });
  const entraData = await entraResp.json();
  if (!entraResp.ok) throw new Error(JSON.stringify(entraData));

  // Hop 2: Entra app-only JWT -> OpenAI 1-hour Bearer token
  const exResp = await fetch("https://auth.openai.com/oauth/token", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({
      grant_type: "urn:ietf:params:oauth:grant-type:token-exchange",
      subject_token_type: "urn:ietf:params:oauth:token-type:jwt",
      subject_token: entraData.access_token,
      identity_provider_id: "idp_************************",
      service_account_id: "user-************************"
    })
  });
  const exData = await exResp.json();
  if (!exResp.ok) throw new Error(JSON.stringify(exData));
  console.log("OPENAI_EXCHANGE:", { status: exResp.status, token_type: exData.token_type, expires_in: exData.expires_in });

  // Hop 3: Call OpenAI API with short-lived Bearer token
  const apiResp = await fetch("https://api.openai.com/v1/models", {
    headers: {
      Authorization: `Bearer ${exData.access_token}`,
      "OpenAI-Project": "proj_************************"
    }
  });
  const apiData = await apiResp.json();
  console.log("OPENAI_API:", { status: apiResp.status, modelCount: apiData.data?.length });
})();
'
```

## Cost Control & Cleanup

```bash
# Pause AKS node compute (~$0 while stopped)
az aks stop --resource-group rg-openai-wif --name aks-openai-wif

# Or delete all Azure resources when done
az group delete --name rg-openai-wif --yes --no-wait
az ad app delete --id <AUDIENCE_APP_UUID>
```

---

# Part 6: How the Cryptographic Trust Chain Works

## 1. What Is the IdP & Who Signs What?

- **Microsoft Entra ID** (your tenant `<TENANT_UUID>`) is the **Identity Provider (IdP)** for OpenAI.
- On OpenAI's side, `idp_************************` is OpenAI's saved trust record pinning your Entra tenant's issuer URL (`https://login.microsoftonline.com/<TENANT_UUID>/v2.0`) and expected audience (`<AUDIENCE_APP_UUID>`).
- Before minting any JWT, Entra checks `appRoleAssignmentRequired: true` on `openai-wif-audience` and confirms `id-openai-wif` holds the **`OpenAI.Invoke`** role.
- Entra then signs `base64url(header) + "." + base64url(payload)` with **Microsoft's private RSA key (`RS256`)**. Nobody outside Microsoft holds that private key; altering a single character in the payload immediately breaks the signature.

## 2. Inside the Signed Entra App-Only JWT (`header.payload.signature`)

**Header:**
```json
{
  "typ": "JWT",
  "alg": "RS256",
  "kid": "<ENTRA_JWKS_KEY_ID_***>"
}
```

**Payload:**
```json
{
  "iss": "https://login.microsoftonline.com/<TENANT_UUID>/v2.0",
  "aud": "<AUDIENCE_APP_UUID>",
  "idtyp": "app",
  "roles": ["OpenAI.Invoke"],
  "sub": "<MANAGED_IDENTITY_PRINCIPAL_UUID>",
  "oid": "<MANAGED_IDENTITY_PRINCIPAL_UUID>",
  "azp": "<MANAGED_IDENTITY_CLIENT_UUID>",
  "tid": "<TENANT_UUID>",
  "ver": "2.0",
  "iat": 1700000000,
  "nbf": 1700000000,
  "exp": 1700086400
}
```

**Signature:**
```text
RSASHA256(base64url(header) + "." + base64url(payload), Microsoft_Private_Key)
```

## 3. What Is `kid` (Key ID) & How Does Key Rotation Work?

`kid` stands for **Key ID** — a lookup label in the JWT header telling OpenAI which public RSA key to select from Microsoft's public key set (**JWKS**).

Microsoft rotates signing keys regularly and publishes multiple active RSA public keys simultaneously at `https://login.microsoftonline.com/<TENANT_UUID>/discovery/v2.0/keys`:

```json
{
  "total_keys": 5,
  "all_kids": [
    "<ROTATING_KEY_ID_1_***>",
    "<ENTRA_JWKS_KEY_ID_***>",
    "<ROTATING_KEY_ID_3_***>",
    "<ROTATING_KEY_ID_4_***>",
    "<ROTATING_KEY_ID_5_***>"
  ],
  "matched_key": {
    "kty": "RSA",
    "use": "sig",
    "kid": "<ENTRA_JWKS_KEY_ID_***>",
    "e": "AQAB",
    "n": "<RSA_PUBLIC_MODULUS_***...>",
    "issuer": "https://login.microsoftonline.com/<TENANT_UUID>/v2.0"
  }
}
```

- **Zero-maintenance rotation:** Because OpenAI's provider uses **JWKS source: `OIDC discovery`**, OpenAI refreshes Microsoft's JWKS automatically whenever Microsoft rotates keys.
- **Unforgeable:** OpenAI **only** looks up `kid` inside Microsoft's JWKS from your pinned **OIDC issuer**. A made-up `kid` isn't found; a real Microsoft `kid` fails RSA signature verification without Microsoft's private key.

## 4. The 5-Step OpenAI Verification Flow

When either your Azure Function or AKS Pod POSTs the Entra app-only JWT to `https://auth.openai.com/oauth/token`:

1. **Load your pinned Provider config (`idp_************************`):**
   OpenAI reads your pinned **OIDC issuer** (`https://login.microsoftonline.com/<TENANT_UUID>/v2.0`) and **Audience** (`<AUDIENCE_APP_UUID>`). It never trusts an arbitrary issuer URL from an incoming token.
2. **Discover Microsoft's public keys & match `kid`:**
   OpenAI fetches `<OIDC issuer>/.well-known/openid-configuration` → `jwks_uri` (`.../discovery/v2.0/keys`) → selects the public RSA key whose `kid` matches `<ENTRA_JWKS_KEY_ID_***>` in the JWT header.
3. **Verify the cryptographic `RS256` signature:**
   Checks `signature` against `header.payload` with Microsoft's public key — proving Microsoft Entra ID signed these exact claims and nothing was tampered with.
4. **Enforce core token guards (`iss`, `aud`, lifetime):**
   - `iss` matches your configured OIDC issuer
   - `aud` matches `<AUDIENCE_APP_UUID>` (prevents tokens minted for Storage/Graph from being replayed at OpenAI)
   - `nbf <= now < exp`
5. **Evaluate CEL transformations & Service Account Mapping:**
   - Computes `openai.has_invoke_role` via `'OpenAI.Invoke' in assertion.roles ? 'true' : 'false'`.
   - Verifies `idtyp == "app"`, `openai.has_invoke_role == "true"`, `tid == <TENANT_UUID>` (and `sub`/`azp` if pinned).
   - Mints a **short-lived 1-hour (`expires_in: 3600`) OpenAI Bearer token** scoped to `<OPENAI_SERVICE_ACCOUNT_NAME>` in `<OPENAI_PROJECT_NAME>`.

---

## Summary: Why It Works Without Static Keys

Trust is enforced by **two independent layers**:
1. **Microsoft's RSA signature** (verified via OIDC Discovery + `kid` + JWKS) proves *"these claims (`idtyp: "app"`, `aud`, `roles: ["OpenAI.Invoke"]`, `sub`, `azp`, `tid`) were genuinely signed by your Entra tenant."*
2. **OpenAI's Audience + CEL + Service Account Mapping** proves *"this exact app-only Azure identity holds `OpenAI.Invoke` and is explicitly authorized to act as this OpenAI service account."*
