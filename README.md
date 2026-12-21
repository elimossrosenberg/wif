# Azure Managed Identity → OpenAI Workload Identity Federation (Complete Setup & Deep Dive)

A full end-to-end guide covering **Part 1: Step-by-Step Setup** (Microsoft Entra ID, custom App Role, Managed Identity, Azure Function App, and OpenAI Platform) followed by **Part 2: How the Cryptographic Trust Chain Works** (`RS256`, `kid`, OIDC Discovery / JWKS, and the 5-step verification flow) — with **zero static OpenAI API keys** stored in Azure.

> **Redaction legend:** Real UUIDs, key IDs, subscription/tenant IDs, resource names, and OpenAI account IDs have been replaced with `<PLACEHOLDER>` / `***` markers.

---

# Part 1: Step-by-Step Setup Runbook

## Step 1 — Install & Sign In to Azure CLI

```bash
# macOS (Homebrew)
brew install azure-cli

# Sign in and pick your target subscription
az login
az account show --query "{subscription:name, subscriptionId:id, tenantId:tenantId}" -o json
```

Record your values for the commands below:
- `<SUBSCRIPTION_UUID>`
- `<TENANT_UUID>`
- `<REGION>` (e.g., `eastus2`)

---

## Step 2 — Create the Microsoft Entra Audience App, Custom App Role & Service Principal

OpenAI needs a dedicated **audience (`aud`)** so tokens minted for other Azure services (like Storage or Microsoft Graph) can never be replayed at OpenAI. Adding a custom **Entra App Role** lets Entra enforce which managed identities are allowed to mint tokens for this audience.

1. Create `entra-app-roles.json` defining an application-level Entra role (`allowedMemberTypes: ["Application"]` is required for Managed Identities):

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

2. Create the Entra Application Registration and its corresponding Service Principal:

   ```bash
   # Create Entra app registration (returns appId = <AUDIENCE_APP_UUID>, id = <AUDIENCE_APP_OBJECT_UUID>)
   az ad app create \
     --display-name openai-wif-audience \
     --sign-in-audience AzureADMyOrg \
     --app-roles @entra-app-roles.json \
     -o json

   # Create Service Principal (returns id = <AUDIENCE_SP_OBJECT_UUID>)
   az ad sp create --id <AUDIENCE_APP_UUID> -o json
   ```

3. Set the **Application ID URI** (`api://<AUDIENCE_APP_UUID>`) and opt into **v2.0 access tokens** (`requestedAccessTokenVersion: 2`) via Microsoft Graph so tokens use the clean v2.0 OIDC issuer (`https://login.microsoftonline.com/<TENANT_UUID>/v2.0`):

   ```bash
   cat <<'EOF' > entra-app-patch.json
   {
     "identifierUris": [
       "api://<AUDIENCE_APP_UUID>"
     ],
     "api": {
       "requestedAccessTokenVersion": 2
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

2. Grant the `OpenAI.Invoke` Entra App Role to the Managed Identity, and enforce `appRoleAssignmentRequired: true` on the audience Service Principal so **only** assigned identities can obtain tokens:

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

## Step 4 — Create & Configure the Azure Function App (Flex Consumption)

> **Why Flex Consumption?** Serverless Azure Functions (Flex Consumption, Linux, Node.js 22) scales to zero (~$0 idle cost), works immediately even on new Azure subscriptions whose dedicated App Service Plan VM quota starts at `0`, and exposes the same native `IDENTITY_ENDPOINT` / `IDENTITY_HEADER` Managed Identity sidecar as App Service.

1. Register `Microsoft.Storage` (if not already registered) and create the backing Storage Account:

   ```bash
   az provider register --namespace Microsoft.Storage --wait

   az storage account create \
     --name <STORAGE_ACCOUNT_NAME> \
     --resource-group rg-openai-wif \
     --location <REGION> \
     --sku Standard_LRS \
     --kind StorageV2
   ```

2. Create the Flex Consumption Function App (Node.js 22), attach the Managed Identity, set app settings, and enforce HTTPS:

   ```bash
   az functionapp create \
     --name <FUNCTION_APP_NAME> \
     --resource-group rg-openai-wif \
     --storage-account <STORAGE_ACCOUNT_NAME> \
     --flexconsumption-location <REGION> \
     --runtime node \
     --runtime-version 22 \
     --disable-app-insights true

   az functionapp identity assign \
     --name <FUNCTION_APP_NAME> \
     --resource-group rg-openai-wif \
     --identities "<MANAGED_IDENTITY_RESOURCE_ID>"

   az functionapp config appsettings set \
     --name <FUNCTION_APP_NAME> \
     --resource-group rg-openai-wif \
     --settings \
       AZURE_AUDIENCE="api://<AUDIENCE_APP_UUID>" \
       AZURE_CLIENT_ID="<MANAGED_IDENTITY_CLIENT_UUID>"

   az functionapp update \
     --name <FUNCTION_APP_NAME> \
     --resource-group rg-openai-wif \
     --set httpsOnly=true
   ```

---

## Step 5 — Build, Package & Deploy the Function Code

Create a minimal Node.js v4 Azure Functions project with 4 HTTP routes:
- `GET /api/health` (`anonymous`) — Basic status check (no tokens/secrets).
- `GET /api/claims` (`function` key required) — Requests a live Entra Managed Identity JWT from `IDENTITY_ENDPOINT` and returns the decoded header & claims so you can verify exact `iss`, `aud`, `sub`, `azp`, `tid`, and `roles` values.
- `POST /api/exchange` (`function` key required) — Exchanges the Entra JWT at `https://auth.openai.com/oauth/token` for a short-lived OpenAI Bearer token.
- `POST /api/test-openai` (`function` key required) — Performs the exchange and calls `GET /v1/models` (or `POST /v1/responses` if a `prompt` is provided).

Key runtime mechanics inside the Function:
- **Fetching the Azure Managed Identity token:**
  ```text
  GET ${IDENTITY_ENDPOINT}?api-version=2019-08-01&resource=api://<AUDIENCE_APP_UUID>&client_id=<MANAGED_IDENTITY_CLIENT_UUID>
  Header: X-IDENTITY-HEADER: ${IDENTITY_HEADER}
  ```
- **Exchanging it with OpenAI:**
  ```json
  POST https://auth.openai.com/oauth/token
  {
    "grant_type": "urn:ietf:params:oauth:grant-type:token-exchange",
    "subject_token_type": "urn:ietf:params:oauth:token-type:jwt",
    "subject_token": "<AZURE_ENTRA_JWT>",
    "identity_provider_id": "idp_************************",
    "service_account_id": "user-************************"
  }
  ```

Install dependencies, zip, and deploy:

```bash
npm install --no-audit --no-fund
zip -qr func.zip host.json package.json package-lock.json src node_modules

az functionapp deployment source config-zip \
  --name <FUNCTION_APP_NAME> \
  --resource-group rg-openai-wif \
  --src func.zip \
  --build-remote false
```

Fetch the Function key and inspect the **actual minted Entra JWT claims** before configuring OpenAI:

```bash
FUNC_KEY=$(az functionapp keys list \
  --name <FUNCTION_APP_NAME> \
  --resource-group rg-openai-wif \
  --query functionKeys.default -o tsv)

curl -sS -H "x-functions-key: $FUNC_KEY" \
  "https://<FUNCTION_APP_NAME>.azurewebsites.net/api/claims" | jq '.openaiProviderHints'
```

> **Two critical Entra v2.0 gotchas verified by inspecting `/api/claims`:**
> 1. Even though the workload requests `resource=api://<AUDIENCE_APP_UUID>`, Entra v2.0 emits the **bare GUID** `<AUDIENCE_APP_UUID>` in the JWT's `aud` claim — that bare GUID is what you must put in OpenAI's **Audience** field.
> 2. Entra v2.0 emits **`azp`** (not `appid`) for the managed identity's client ID.

---

## Step 6 — Configure OpenAI Platform (Project, Service Account, IdP & Mapping)

1. **Create a Project & Service Account** in OpenAI Platform:
   - Create (or choose) a Project → record `<OPENAI_PROJECT_ID>` (`proj_************************`).
   - Under that Project → **Service Accounts**, create a Service Account → record `<OPENAI_SERVICE_ACCOUNT_ID>` (`user-************************`).

2. **Create the Workload Identity Provider:**
   - Go to **Organization Settings → Security → Workload Identity Provider → Create provider**.
   - **Name:** `<PROVIDER_NAME>`
   - **OIDC Issuer URL:** `https://login.microsoftonline.com/<TENANT_UUID>/v2.0`
   - **Audience:** `<AUDIENCE_APP_UUID>` *(bare GUID, matching the decoded JWT `aud` claim)*
   - **JWKS source:** Leave on default **OIDC discovery** (no manual JWKS upload needed).
   - *(Optional)* Under **Attribute transformations**, you can add a CEL rule to expose the Entra app role as a scalar attribute (e.g., `openai.role` = `'OpenAI.Invoke' in assertion.roles ? 'OpenAI.Invoke' : ''`).
   - Save and record the generated Provider ID: `idp_************************`.

3. **Create the Service Account Mapping:**
   - Click directly on your newly created provider row (`<PROVIDER_NAME>`) to open its **provider details page**, then click **+ Create mapping**.
   - **Name:** `func-openai-wif`
   - **Project:** `<OPENAI_PROJECT_NAME>` (`proj_************************`)
   - **Service account:** `<OPENAI_SERVICE_ACCOUNT_NAME>` (`user-************************`)
   - **Permissions:** Leave blank (`All`, inherits service account permissions) or select specific API scopes to narrow access.
   - **Claim Key / Value rows** (from your decoded `/api/claims` output):
     - `sub` = `<MANAGED_IDENTITY_PRINCIPAL_UUID>`
     - `azp` = `<MANAGED_IDENTITY_CLIENT_UUID>`
     - `tid` = `<TENANT_UUID>`

---

## Step 7 — Hook Up the OpenAI IDs & Verify End-to-End

Save the non-secret OpenAI identifiers onto your Azure Function App (still zero API keys!):

```bash
az functionapp config appsettings set \
  --name <FUNCTION_APP_NAME> \
  --resource-group rg-openai-wif \
  --settings \
    OPENAI_IDENTITY_PROVIDER_ID="idp_************************" \
    OPENAI_PROJECT_ID="proj_************************" \
    OPENAI_SERVICE_ACCOUNT_ID="user-************************"
```

Run the live token exchange and OpenAI API checks:

```bash
# 1. Verify OAuth 2.0 Token Exchange (returns 200 OK, token_type: Bearer, expires_in: 3600)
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

# 3. Optional: test a live prompt via POST /v1/responses
curl -sS -X POST \
  -H "x-functions-key: $FUNC_KEY" \
  -H "Content-Type: application/json" \
  -d '{"model":"gpt-4.1-mini","prompt":"Say hello from Azure WIF."}' \
  "https://<FUNCTION_APP_NAME>.azurewebsites.net/api/test-openai" | jq
```

*(Make sure `.gitignore` excludes any local key files, `.env*`, `local.settings.json`, `node_modules/`, and `*.zip`.)*

### Cleanup (when done testing)

```bash
az group delete --name rg-openai-wif --yes --no-wait
az ad app delete --id <AUDIENCE_APP_UUID>
```

---

# Part 2: How the Cryptographic Trust Chain Works

## Architecture at a Glance

```mermaid
flowchart LR
    A["Azure Workload\n(Function App + Managed Identity)"]
    B["Microsoft Entra ID\n(Identity Provider / IdP)"]
    C["OpenAI Token Exchange\n(auth.openai.com/oauth/token)"]
    D["OpenAI API\n(api.openai.com/v1/*)"]

    A -- "1. Request token for\napi://<AUDIENCE_APP_UUID>" --> B
    B -- "2. Verify Entra App Role\n& sign RS256 JWT" --> A
    A -- "3. Exchange Entra JWT\n(grant_type=token-exchange)" --> C
    C -. "4. Fetch public RSA keys\nvia OIDC Discovery / JWKS" .-> B
    C -- "5. Verify signature, aud & mapping;\nissue 1-hr Bearer token" --> A
    A -- "6. Call API with\nshort-lived Bearer token" --> D
```

---

## 1. What Is the IdP (Identity Provider)?

- **Microsoft Entra ID** (specifically your Entra tenant `<TENANT_UUID>`) is the **Identity Provider (IdP)** — the authority that attests *"this running Azure workload really is Managed Identity `id-openai-wif`."*
- Inside OpenAI Platform, the **Workload Identity Provider** (`idp_************************`) is OpenAI's saved trust record pointing to your Entra tenant's OIDC issuer URL and expected audience.

---

## 2. Who Signs What (and Why It Can't Be Forged)

1. When the Azure workload requests a token from Azure's local Managed Identity endpoint (`IDENTITY_ENDPOINT`), the Azure platform verifies that the workload actually has the User-Assigned Managed Identity attached.
2. **Microsoft Entra ID** checks the target Entra Application Registration (`openai-wif-audience`):
   - Because `appRoleAssignmentRequired` is set to `true`, Entra verifies that the managed identity has been explicitly granted the custom **`OpenAI.Invoke`** Entra App Role. Any unassigned identity is rejected by Entra before a token is ever minted.
3. **Microsoft Entra ID** assembles the JWT (`header.payload`) and signs it with **Microsoft's private RSA key (`RS256`)**.
   - Neither your Azure workload nor OpenAI ever sees Microsoft's private signing key. Altering a single byte in the payload (`sub`, `aud`, `roles`, `exp`, etc.) immediately breaks the RSA signature.

---

## 3. What Is Inside the Signed JWT

A JWT consists of three base64url-encoded parts: `header.payload.signature`.

### Header (tells OpenAI *how* it was signed and *which* public key to use)
```json
{
  "typ": "JWT",
  "alg": "RS256",
  "kid": "<JWKS_KEY_ID_***>"
}
```

### Payload (the signed claims Microsoft Entra ID is vouching for)
```json
{
  "iss": "https://login.microsoftonline.com/<TENANT_UUID>/v2.0",
  "aud": "<AUDIENCE_APP_UUID>",
  "sub": "<MANAGED_IDENTITY_PRINCIPAL_UUID>",
  "oid": "<MANAGED_IDENTITY_PRINCIPAL_UUID>",
  "azp": "<MANAGED_IDENTITY_CLIENT_UUID>",
  "tid": "<TENANT_UUID>",
  "roles": ["OpenAI.Invoke"],
  "ver": "2.0",
  "iat": 1700000000,
  "nbf": 1700000000,
  "exp": 1700086400
}
```

| Claim | Meaning |
| :--- | :--- |
| `iss` | **Issuer:** Your Microsoft Entra ID tenant (v2.0 endpoint). |
| `aud` | **Audience:** The bare Application (Client) ID GUID of `openai-wif-audience`. Prevents tokens minted for Azure Storage or MS Graph from being replayed at OpenAI. |
| `sub` / `oid` | **Subject / Object ID:** The managed identity's Entra Service Principal Object ID. |
| `azp` | **Authorized Party:** The managed identity's Application (Client) ID (v2.0 equivalent of v1.0's `appid`). |
| `tid` | **Tenant ID:** Pins the identity to your Entra tenant. |
| `roles` | **App Roles:** Entra's signed attestation that this workload holds `OpenAI.Invoke`. |
| `nbf` / `exp` | **Time window:** Token is only valid between `nbf` (not before) and `exp` (expiration). |

### Signature
```text
RSASHA256(base64url(header) + "." + base64url(payload), Microsoft_Private_Key)
```

---

## 4. What Is `kid` (Key ID) and How Does Key Rotation Work?

`kid` stands for **Key ID** — a lookup label in the JWT header telling OpenAI which public RSA key to pull from Microsoft's public key set (**JWKS**).

Microsoft rotates signing keys regularly and publishes multiple active RSA public keys simultaneously at your tenant's JWKS URL (`https://login.microsoftonline.com/<TENANT_UUID>/discovery/v2.0/keys`):

```json
{
  "total_keys": 5,
  "all_kids": [
    "<ROTATING_KEY_ID_1_***>",
    "<JWKS_KEY_ID_***>",
    "<ROTATING_KEY_ID_3_***>",
    "<ROTATING_KEY_ID_4_***>",
    "<ROTATING_KEY_ID_5_***>"
  ],
  "matched_key": {
    "kty": "RSA",
    "use": "sig",
    "kid": "<JWKS_KEY_ID_***>",
    "e": "AQAB",
    "n": "<RSA_PUBLIC_MODULUS_***...>",
    "issuer": "https://login.microsoftonline.com/<TENANT_UUID>/v2.0"
  }
}
```

Why this design is both secure and zero-maintenance:
- **Zero-maintenance rotation:** Because OpenAI's provider is set to **JWKS source: `OIDC discovery`**, whenever Microsoft rotates to a new signing key, OpenAI automatically refreshes the JWKS list and resolves the new `kid` with no manual key updates.
- **Unforgeable:** An attacker can put any `kid` in a forged JWT header, but OpenAI **only** looks up `kid` inside Microsoft's JWKS endpoint discovered from your pinned **OIDC issuer**. A fake `kid` is rejected immediately; a real Microsoft `kid` fails RSA verification because only Microsoft holds the matching private key.

---

## 5. OpenAI Platform Configuration (Sanitized)

### Workload Identity Provider (`idp_************************`)

| Property | Value |
| :--- | :--- |
| **Type** | `OIDC` |
| **OIDC issuer** | `https://login.microsoftonline.com/<TENANT_UUID>/v2.0` |
| **Audience** | `<AUDIENCE_APP_UUID>` |
| **JWKS source** | `OIDC discovery` |
| **JWKS keys** | `-` *(fetched automatically via OIDC discovery)* |
| **Transformations** | `-` *(matching directly on raw claims; optional CEL expressions supported)* |

### Service Account Mapping

| Property | Value |
| :--- | :--- |
| **Target Project** | `<OPENAI_PROJECT_NAME>` (`proj_************************`) |
| **Target Service Account** | `<OPENAI_SERVICE_ACCOUNT_NAME>` (`user-************************`) |
| **Permissions** | `All` *(or narrow to specific scopes like `api.model.request`)* |

**Matched Token Claims:**

| Claim Key | Expected Value |
| :--- | :--- |
| `sub` | `<MANAGED_IDENTITY_PRINCIPAL_UUID>` |
| `azp` | `<MANAGED_IDENTITY_CLIENT_UUID>` |
| `tid` | `<TENANT_UUID>` |

---

## 6. The Complete 5-Step Trust Verification Flow

When the Azure workload sends an OAuth 2.0 Token Exchange request (`POST https://auth.openai.com/oauth/token`) with `grant_type=urn:ietf:params:oauth:grant-type:token-exchange`, `subject_token=<AZURE_JWT>`, `identity_provider_id=idp_************************`, and `service_account_id=user-************************`:

1. **Load your pinned Provider configuration**
   OpenAI looks up `idp_************************` and loads your pinned **OIDC issuer** (`https://login.microsoftonline.com/<TENANT_UUID>/v2.0`) and **Audience** (`<AUDIENCE_APP_UUID>`). It never trusts an unconfigured issuer from an incoming token.

2. **Discover Microsoft's public keys & select the matching `kid`**
   Because **JWKS source** is `OIDC discovery`, OpenAI fetches:
   ```text
   https://login.microsoftonline.com/<TENANT_UUID>/v2.0/.well-known/openid-configuration
   ```
   follows its `jwks_uri` (`.../discovery/v2.0/keys`), and selects the public RSA key whose `kid` matches `<JWKS_KEY_ID_***>` in the JWT header.

3. **Verify the cryptographic RS256 signature**
   OpenAI verifies `signature` against `header.payload` using Microsoft's public RSA key. Passing this check cryptographically proves that **Microsoft Entra ID** signed these exact claims and nothing was tampered with.

4. **Enforce core token guards (`iss`, `aud`, lifetime)**
   - `iss` in the JWT matches the provider's configured **OIDC issuer**
   - `aud` in the JWT matches the provider's configured **Audience** (`<AUDIENCE_APP_UUID>`)
   - Current time is within `nbf <= now < exp` (token is live and unexpired)

5. **Authorize via your Service Account Mapping**
   OpenAI checks the verified claims against the mapping rules for `user-************************`:
   - `sub == <MANAGED_IDENTITY_PRINCIPAL_UUID>`
   - `azp == <MANAGED_IDENTITY_CLIENT_UUID>`
   - `tid == <TENANT_UUID>`
   *(Meanwhile, Azure Entra already enforced `OpenAI.Invoke` role membership before minting the JWT.)*

   Once all rules match, OpenAI issues a **short-lived OpenAI Bearer access token (`expires_in: 3600`)** scoped to `<OPENAI_SERVICE_ACCOUNT_NAME>` in `<OPENAI_PROJECT_NAME>`, which the workload uses to call `https://api.openai.com/v1/*`.

---

## Summary: Why It Works Without Static Keys

Trust is enforced by **two independent gates**:
1. **Microsoft's RSA signature** (verified via OIDC Discovery + `kid` + JWKS) proves *"these claims are genuinely from your Entra tenant and untampered."*
2. **OpenAI's Audience + Service Account Mapping** proves *"this exact Azure managed identity is explicitly authorized to impersonate this OpenAI service account."*
