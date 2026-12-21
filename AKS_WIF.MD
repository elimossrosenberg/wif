# AKS → Microsoft Entra ID (App-Only) → OpenAI Workload Identity Federation

A complete end-to-end setup guide and cryptographic walkthrough for authenticating workloads running on **Azure Kubernetes Service (AKS)** to the **OpenAI API** using **zero static OpenAI API keys** and **zero Azure client secrets** — enforcing a strict **Microsoft Entra ID app-only token** (`idtyp: "app"`, `aud` matching the Entra Application Client ID, and `roles` containing `OpenAI.Invoke`).

> **Redaction legend:** Real UUIDs, key IDs, subscription/tenant IDs, cluster GUIDs, and OpenAI account IDs have been replaced with `<PLACEHOLDER>` / `***` markers.

---

# Part 1: Step-by-Step Setup Runbook

## Step 1 — Prerequisites, Azure Login & Provider Registration

```bash
# macOS (Homebrew)
brew install azure-cli kubernetes-cli

# Sign in and verify your target subscription
az login
az account show --query "{subscription:name, subscriptionId:id, tenantId:tenantId}" -o json

# Register required Azure resource providers
az provider register --namespace Microsoft.Compute --wait
az provider register --namespace Microsoft.Network --wait
az provider register --namespace Microsoft.ContainerService --wait

# Check available VM vCPU quota in your target region (e.g., eastus2)
az vm list-usage --location <REGION> \
  --query "[?limit!='0' && (contains(name.value, 'cores') || contains(name.value, 'BSFamily'))].{name:name.value, current:currentValue, limit:limit}" \
  -o table
```

Record these values for the steps below:
- `<SUBSCRIPTION_UUID>`
- `<TENANT_UUID>`
- `<REGION>` (e.g., `eastus2`)

---

## Step 2 — Create the Entra Audience App, Custom App Role & `idtyp` Optional Claim

Instead of letting AKS authenticate directly to OpenAI with raw Kubernetes tokens, we route AKS through **Microsoft Entra ID** so Entra enforces centralized RBAC (`OpenAI.Invoke`) and stamps an explicit app-only claim (`idtyp: "app"`).

1. Define an application-only Entra App Role in `entra-app-roles.json` (`allowedMemberTypes: ["Application"]` ensures Entra will never issue this role to a delegated human user token):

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
   - Emit **v2.0** access tokens (`requestedAccessTokenVersion: 2`, which emits `<AUDIENCE_APP_UUID>` as `aud` and `https://login.microsoftonline.com/<TENANT_UUID>/v2.0` as `iss`)
   - Include the **`idtyp`** optional claim on access tokens so every app-only token explicitly carries `"idtyp": "app"`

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

## Step 3 — Create Resource Group, Managed Identity & Assign the Entra Role

1. Create the Resource Group and User-Assigned Managed Identity:

   ```bash
   az group create --name rg-openai-wif --location <REGION>

   # Returns:
   #   clientId    = <MANAGED_IDENTITY_CLIENT_UUID>
   #   principalId = <MANAGED_IDENTITY_PRINCIPAL_UUID>
   az identity create \
     --name id-openai-wif \
     --resource-group rg-openai-wif \
     --location <REGION> \
     -o json
   ```

2. Assign the **`OpenAI.Invoke`** Entra App Role to `id-openai-wif` and enforce `appRoleAssignmentRequired: true` on `openai-wif-audience` so unassigned identities are rejected by Entra:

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

## Step 4 — Create a Minimalist AKS Cluster with OIDC Issuer & Workload Identity

Create a free-tier, single-node (`Standard_B2s`) AKS cluster with both `--enable-oidc-issuer` and `--enable-workload-identity`:

```bash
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

---

## Step 5 — Federate the AKS ServiceAccount onto the Managed Identity

Create a Federated Identity Credential on `id-openai-wif` telling Microsoft Entra ID to trust Kubernetes tokens issued by your AKS cluster for `ServiceAccount/openai-wif` in namespace `default`:

```bash
az identity federated-credential create \
  --name aks-openai-wif-fic \
  --identity-name id-openai-wif \
  --resource-group rg-openai-wif \
  --issuer "<AKS_OIDC_ISSUER_URL>" \
  --subject "system:serviceaccount:default:openai-wif" \
  --audience "api://AzureADTokenExchange"
```

---

## Step 6 — Deploy the AKS Workload Identity Pod

Create `aks-entra-pod.yaml`. Adding the `azure.workload.identity/client-id` annotation on the `ServiceAccount` and `azure.workload.identity/use: "true"` label on the `Pod` causes the AKS Workload Identity mutating webhook to automatically inject:
- `AZURE_CLIENT_ID` (`<MANAGED_IDENTITY_CLIENT_UUID>`)
- `AZURE_TENANT_ID` (`<TENANT_UUID>`)
- `AZURE_AUTHORITY_HOST` (`https://login.microsoftonline.com/`)
- `AZURE_FEDERATED_TOKEN_FILE` (`/var/run/secrets/azure/tokens/azure-identity-token`, projected with `aud: api://AzureADTokenExchange`)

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

Apply and wait for the pod to be ready:
```bash
kubectl apply -f aks-entra-pod.yaml
kubectl wait --for=condition=Ready pod/openai-wif-entra-demo --timeout=120s
```

---

## Step 7 — Mint & Inspect the Live Entra App-Only JWT from Inside AKS

From inside the pod, exchange the Kubernetes federated token (`AZURE_FEDERATED_TOKEN_FILE`) at Microsoft Entra's OAuth 2.0 v2.0 `client_credentials` token endpoint for an Entra app-only JWT scoped to `api://<AUDIENCE_APP_UUID>/.default`:

```bash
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
  const [h, p] = data.access_token.split(".");
  const dec = s => JSON.parse(Buffer.from(s, "base64url").toString());
  console.log(JSON.stringify({ header: dec(h), payload: dec(p) }, null, 2));
})();
'
```

Expected verified claims in the minted Entra JWT:
```json
{
  "header": {
    "typ": "JWT",
    "alg": "RS256",
    "kid": "<ENTRA_JWKS_KEY_ID_***>"
  },
  "payload": {
    "iss": "https://login.microsoftonline.com/<TENANT_UUID>/v2.0",
    "aud": "<AUDIENCE_APP_UUID>",
    "idtyp": "app",
    "roles": ["OpenAI.Invoke"],
    "sub": "<MANAGED_IDENTITY_PRINCIPAL_UUID>",
    "oid": "<MANAGED_IDENTITY_PRINCIPAL_UUID>",
    "azp": "<MANAGED_IDENTITY_CLIENT_UUID>",
    "tid": "<TENANT_UUID>",
    "ver": "2.0"
  }
}
```

---

## Step 8 — Configure OpenAI Platform (Provider, CEL Rule & Mapping)

1. **Create a Project & Service Account** in OpenAI Platform:
   - Project ID: `proj_************************`
   - Service Account ID: `user-************************`

2. **Create the Workload Identity Provider** (**Organization Settings → Security → Workload Identity Provider → Create provider**):
   - **Name:** `<PROVIDER_NAME>`
   - **OIDC Issuer URL:** `https://login.microsoftonline.com/<TENANT_UUID>/v2.0`
   - **Audience:** `<AUDIENCE_APP_UUID>` *(matches the Entra Application Client ID in `aud`)*
   - **JWKS source:** `OIDC discovery` *(default)*
   - **Attribute transformations → + Add** *(turns the `roles` JSON array into a matchable scalar attribute)*:
     - Left (`openai.`): `has_invoke_role`
     - Right (CEL): `'OpenAI.Invoke' in assertion.roles ? 'true' : 'false'`
   - Save and record the Provider ID: `idp_************************`.

3. **Create the Service Account Mapping** (click into `<PROVIDER_NAME>` → **+ Create mapping**):
   - **Name:** `aks-entra-app-only`
   - **Project:** `<OPENAI_PROJECT_NAME>` (`proj_************************`)
   - **Service account:** `<OPENAI_SERVICE_ACCOUNT_NAME>` (`user-************************`)
   - **Permissions:** Leave blank (`All`) or select narrower API scopes.
   - **Claim Key / Value rows:**

     | Key | Value | What it enforces |
     | :--- | :--- | :--- |
     | `idtyp` | `app` | Strictly requires an Entra **app-only** token (rejects user/delegated tokens) |
     | `openai.has_invoke_role` | `true` | Requires `roles` array to contain `OpenAI.Invoke` |
     | `tid` | `<TENANT_UUID>` | Pins to your Entra tenant |
     | `sub` | `<MANAGED_IDENTITY_PRINCIPAL_UUID>` | *(Optional)* Pins to `id-openai-wif`'s principal ID |
     | `azp` | `<MANAGED_IDENTITY_CLIENT_UUID>` | *(Optional)* Pins to `id-openai-wif`'s client ID |

---

## Step 9 — Run the End-to-End Test from Inside AKS

Execute the full double-federation flow (**AKS K8s token → Entra app-only JWT → OpenAI 1-hour Bearer token → `GET /v1/models`**):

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

  // Hop 2: Entra app-only JWT -> OpenAI short-lived Bearer token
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

### Cost Control & Cleanup

```bash
# Pause the AKS node VM (~$0 compute while stopped)
az aks stop --resource-group rg-openai-wif --name aks-openai-wif

# Or delete everything when finished
az group delete --name rg-openai-wif --yes --no-wait
az ad app delete --id <AUDIENCE_APP_UUID>
```

---

# Part 2: How the Double-Federation Trust Chain Works

## Architecture at a Glance

```mermaid
flowchart LR
    P["AKS Pod\n(ServiceAccount: default/openai-wif)"]
    K["AKS OIDC Issuer\n(*.oic.prod-aks.azure.com)"]
    E["Microsoft Entra ID\n(login.microsoftonline.com/<TENANT_UUID>/v2.0)"]
    O["OpenAI Token Exchange\n(auth.openai.com/oauth/token)"]
    A["OpenAI API\n(api.openai.com/v1/*)"]

    P -- "1. Projected K8s JWT\n(aud: api://AzureADTokenExchange)" --> E
    E -. "2. Verify K8s JWT via\nAKS OIDC Discovery + FIC" .-> K
    E -- "3. Verify OpenAI.Invoke role &\nissue Entra app-only JWT\n(idtyp: app, aud: <AUDIENCE_APP_UUID>)" --> P
    P -- "4. Exchange Entra JWT\n(grant_type=token-exchange)" --> O
    O -. "5. Fetch Entra public RSA key\nmatching header kid via JWKS" .-> E
    O -- "6. Check RS256, aud, idtyp=app,\nCEL roles check -> 1-hr Bearer token" --> P
    P -- "7. Call OpenAI API" --> A
```

## Why Route AKS Through Entra ID Instead of Direct K8s OIDC?

| Capability | Direct AKS OIDC → OpenAI | AKS → Entra App-Only → OpenAI (this guide) |
| :--- | :--- | :--- |
| **OpenAI IdPs needed for N clusters** | 1 IdP per AKS cluster | **1 single Entra IdP** for your entire Azure tenant |
| **Centralized RBAC revocation** | Edit OpenAI mappings | Revoke `OpenAI.Invoke` role or FIC in Entra ID |
| **App-only token enforcement (`idtyp: "app"`)** | N/A | **Yes** — verified cryptographically by OpenAI |
| **Entra App Role enforcement (`roles`)** | N/A | **Yes** — enforced by both Entra (`appRoleAssignmentRequired`) and OpenAI CEL |

---

## Understanding `kid` (Key ID) & Key Rotation

Both hops use standard OIDC Discovery + JWKS with `kid` (Key ID) lookup:
- The JWT header carries `"alg": "RS256"` and `"kid": "<ENTRA_JWKS_KEY_ID_***>"`.
- Microsoft publishes multiple active RSA public keys simultaneously at `https://login.microsoftonline.com/<TENANT_UUID>/discovery/v2.0/keys` so signing keys can rotate seamlessly without downtime.
- Because OpenAI's provider uses **JWKS source: `OIDC discovery`**, OpenAI resolves `<OIDC issuer>/.well-known/openid-configuration` → `jwks_uri` → matches the public RSA key by `kid` automatically.
- `kid` is never trusted blindly: OpenAI **only** looks up keys at your pinned Entra `OIDC issuer`, so a forged `kid` is rejected and a real `kid` fails RSA verification without Microsoft's private key.

---

## The 5-Step OpenAI Verification Flow

When the AKS pod POSTs the Entra app-only JWT to `https://auth.openai.com/oauth/token`:

1. **Load your pinned Entra Provider (`idp_************************`):**
   OpenAI reads your configured **OIDC issuer** (`https://login.microsoftonline.com/<TENANT_UUID>/v2.0`) and **Audience** (`<AUDIENCE_APP_UUID>`).
2. **Discover Microsoft's public RSA keys & match `kid`:**
   OpenAI fetches `.well-known/openid-configuration` → `jwks_uri` → selects the RSA public key matching the JWT header's `kid`.
3. **Verify the `RS256` signature:**
   Cryptographically proves Microsoft Entra ID signed `header.payload` and nobody altered a single claim.
4. **Enforce core JWT guards (`iss`, `aud`, lifetime):**
   - `iss` == `https://login.microsoftonline.com/<TENANT_UUID>/v2.0`
   - `aud` == `<AUDIENCE_APP_UUID>` *(matches your Entra Application Client ID)*
   - `nbf <= now < exp`
5. **Evaluate CEL transformations & Service Account Mapping:**
   - Computes `openai.has_invoke_role` from `'OpenAI.Invoke' in assertion.roles ? 'true' : 'false'`.
   - Verifies `idtyp == "app"`, `openai.has_invoke_role == "true"`, `tid == <TENANT_UUID>` (plus `sub`/`azp` if pinned).
   - Mints a **1-hour (`expires_in: 3600`) OpenAI Bearer token** for `<OPENAI_SERVICE_ACCOUNT_NAME>` in `<OPENAI_PROJECT_NAME>`.
