# tfc-learning
This experiment is designed to standardize GCP IAM across any large system by treating roles as **Modular Capabilities** rather than monolithic titles. By using a "Base + Diff" logic, maintainers can ensure a clean, auditable repository where the intent of every permission is clear.

---

### ## The Goal
**Automated Least-Privilege Role Engineering**
To create a Terraform-driven framework that generates custom GCP roles by:
1.  **Inheritance:** Using a low-privilege `base_role` (e.g., `roles/viewer`) as a starting point.
2.  **Refinement:** Surgically removing risky permissions via `exclusions`.
3.  **Augmentation:** Adding only necessary functional permissions via `inclusions`.
4.  **Abstraction:** Moving the complexity out of HCL and into readable **YAML** capability files.

---

### ## The Constraints

| Category | Constraint |
| :--- | :--- |
| **Security** | **No Admin Roles:** You cannot use `*.admin` or `editor/owner` as a base. Everything must be built up from the "Viewer" level or lower. |
| **Observability** | **No Telemetry Overlap:** Since **external monitoring** is the source of truth, custom roles should exclude native GCP logging/monitoring permissions to keep the "permission surface" small. |
| **Compliance** | **Data Exfiltration:** Roles (especially for Terraform SAs) must explicitly exclude `export` and `setIamPolicy` permissions to prevent unauthorized data movement or shadow admin creation. |
| **Technical** | **GCP Limits:** Custom roles are capped at **1,500 permissions**. Using broad base roles can risk hitting this limit or including "unsupported" permissions that break the Terraform apply. |
| **Operational** | **Functional Naming:** Roles must be named by **Capability** (e.g., `sql.provisioner`) rather than Personas (e.g., `db.manager`) to allow for better composability. |

---

### ## Next Step
To make this robust, consider adding a **validation block** to the Terraform code that checks for "illegal" base roles (like `roles/owner`) and stops the deployment if someone tries to use them.

```
role:
  id: "org.cap.tfProvisioner"
  name: "Capability: Infrastructure Provisioner"
  description: "Restricted to resource creation/management. No Admin roles used as base."
  base_roles:
    - "roles/compute.viewer"
    - "roles/cloudsql.viewer"
    - "roles/storage.viewer"
  inclusions:
    # --- Compute Provisioning ---
    - "compute.instances.create"
    - "compute.instances.update"
    - "compute.disks.create"
    # --- SQL Provisioning ---
    - "cloudsql.instances.create"
    - "cloudsql.instances.update"
    - "cloudsql.databases.create"
    # --- Storage Provisioning ---
    - "storage.buckets.create"
    - "storage.buckets.update"
  exclusions:
    # Explicitly blocking the 'dangerous' stuff just to be safe
    - "resourcemanager.projects.setIamPolicy"
    - "cloudsql.instances.export"
    - "storage.objects.get" # Terraform doesn't need to read your data


role:
  id: "org.cap.appWorkload"
  name: "Capability: Application Data Access"
  description: "Purely for data plane operations. No infrastructure modification rights."
  base_roles:
    - "roles/cloudsql.client"      # Standard least-privilege for connecting
    - "roles/storage.objectViewer" # Read objects
  inclusions:
    # Add ONLY the ability to write/delete objects if the app requires it
    - "storage.objects.create"
    - "storage.objects.delete"
  exclusions:
    # Ensure the app can NEVER touch the bucket or instance config
    - "storage.buckets.update"
    - "cloudsql.instances.restart"
    - "cloudsql.instances.update"

role:
  id: "org.cap.sqlProvisioner"
  name: "Capability: SQL Infrastructure Provisioning"
  description: "Allows creation and configuration of Cloud SQL instances. No data access."
  base_roles:
    - "roles/cloudsql.viewer" # Provides the 'get' and 'list' baseline
  inclusions:
    - "cloudsql.instances.create"
    - "cloudsql.instances.update"
    - "cloudsql.databases.create"
    - "cloudsql.databases.update"
    - "cloudsql.users.create"
    - "cloudsql.users.update"
  exclusions:
    - "cloudsql.instances.export"   # Block data exfiltration
    - "cloudsql.instances.delete"   # Block accidental deletion via SA
    - "cloudsql.instances.restoreBackup"

role:
  id: "org.cap.sqlWorkload"
  name: "Capability: SQL Application Runtime"
  description: "Minimal permissions for an application to connect to a SQL instance."
  base_roles: [] # Starting from absolute zero for security peace of mind
  inclusions:
    - "cloudsql.instances.get"      # To "see" the instance it's connecting to
    - "cloudsql.instances.connect"  # Required for the Cloud SQL Auth Proxy
    - "cloudsql.users.get"          # To verify thirectory
```

```
locals {
  capability_files = fileset("${path.module}/capabilities", "*.yaml")
  capabilities     = { for f in local.capability_files : f => yamldecode(file("${path.module}/capabilities/${f}")).role }

  # Extract a unique list of all base_roles mentioned across all files to avoid duplicate API calls
  unique_base_roles = distinct(flatten([for c in local.capabilities : c.base_roles]))
}

# 2. Fetch the permissions for the requested Base Roles
data "google_iam_role" "base" {
  for_each = toset(local.unique_base_roles)
  name     = each.value
}

# 3. Create the Custom Roles with Logic
resource "google_project_iam_custom_role" "capability_roles" {
  for_each = local.capabilities

  role_id     = each.value.id
  title       = each.value.name
  description = each.value.description

  # LOGIC: (Union of all Base Role perms) - (Exclusions) + (Inclusions)
  permissions = setunion(
    setsubtract(
      flatten([for r in each.value.base_roles : data.google_iam_role.base[r].included_permissions]),
      lookup(each.value, "exclusions", [])
    ),
    lookup(each.value, "inclusions", [])
  )
}

# Optional: Output the results for verification
output "created_custom_roles" {
  value = { for k, v in google_project_iam_custom_role.capability_roles : k => v.id }
}
```