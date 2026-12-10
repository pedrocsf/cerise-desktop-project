Fact Sheet: sensitive_file_access
Script Objective

This detection monitors read and write access to highly sensitive system and user files that store credentials, security policies, authentication data, kernel boot configuration, and critical secrets. These files are foundational to the security model of a Linux system and are normally accessed only by a small set of trusted system components, administrators, or the specific client tools that own them.

Because path matching is performed inside the kernel at `security_file_open` using resolved dentry and parent-directory chains (with `procfs` identified via `PROC_SUPER_MAGIC`), this sensor captures access regardless of the user's `$HOME` location, regardless of whether the target was opened via a relative path or symlink (for example, changing into `~/.ssh` and opening `id_rsa`), and across both 64-bit and 32-bit processes.

The sensor covers:

System authentication and privilege policy files: `/etc/passwd`, `/etc/shadow`, `/etc/gshadow`, `/etc/sudoers`, and drop-in rules under `/etc/sudoers.d/*`.

Kernel persistence configuration: write attempts to `/etc/modules-load.d/*`, which controls kernel modules loaded automatically at boot.

Process environment and kernel info under `procfs`: `/proc/<pid>/environ` (which can expose secrets passed via environment variables), `/proc/sys/kernel/modules`, `/proc/cmdline`, and `/proc/version`.

SSH keys and configuration in `/etc/ssh/*` and under any `.ssh/` directory across any `$HOME` or path, including `id_rsa`, `id_dsa`, `id_ed25519`, `id_ecdsa`, `authorized_keys`, and `config`.

User and cloud/developer credential files in any directory or `$HOME`: `.netrc`, `.git-credentials`, `.pypirc`, `.npmrc`, `.aws/credentials`, `.kube/config`, and `.docker/config.json`, as well as `/root/.bashrc`, `/root/.bash_history`, `/var/log/auth.log`, `/var/log/secure`, and `/var/log/audit/audit.log`.

Unauthorized access to these files can enable attackers to:

Steal password hashes, API tokens, cloud credentials, registry tokens, or SSH private keys for offline cracking or lateral movement.

Escalate privileges by modifying authentication or authorization rules (`/etc/shadow`, `/etc/gshadow`, `/etc/sudoers`, `/etc/sudoers.d/*`).

Establish persistence by adding users, authorized SSH keys, shell startup commands, or boot-time kernel module entries under `/etc/modules-load.d/*`.

Harvest operational intelligence and cleartext secrets from `/proc/<pid>/environ`, shell history, or developer configuration files.

A recurring delivery mechanism for this category is path traversal: a filename or path segment supplied by an untrusted source (a request parameter, an archive entry name, a request format/extension) containing `../` sequences, so that a file operation intended to stay inside one directory escapes to an arbitrary location. Because resolved kernel paths no longer contain `../`, a dedicated `do_sys_open` probe retains `PATH_TRAVERSAL` detection on raw user-supplied paths alongside the kernel-resolved `security_file_open` monitoring.

The objective of this script is to identify abnormal or unexpected access to these sensitive files, especially when performed by processes that do not normally require such access, and to catch the traversal mechanisms that produce such access.

Anomaly Patterns

A network-facing or application process (such as nginx, apache, or application servers) attempting to read highly restricted files like `/etc/shadow`, `/etc/gshadow`, `/etc/sudoers`, or `/etc/sudoers.d/*`.

An unprivileged user, shell script, or unexpected binary accessing private SSH keys (`id_rsa`, `id_dsa`, `id_ed25519`, `id_ecdsa`) in `/root/.ssh/`, `/home/*/.ssh/`, or `/etc/ssh/`, especially when opened via relative paths or by a 32-bit payload.

Unexpected processes reading user or cloud credential files (`.netrc`, `.git-credentials`, `.pypirc`, `.npmrc`, `.aws/credentials`, `.kube/config`, `.docker/config.json`) outside of their owning CLI tools, which is a common credential-harvesting pattern in infostealers and post-exploitation scripts.

Processes reading `/proc/<pid>/environ` of other processes (especially services, containers, or root-owned daemons) to harvest API keys, database passwords, or cloud tokens stored in environment variables.

Write access (`O_WRONLY`, `O_RDWR`, `O_CREAT`, or `O_TRUNC`) to `/etc/modules-load.d/*` outside of legitimate package installation or system administration, indicating an attempt to persist a kernel module across reboots.

Attempts to write to identity and authorization files such as `/etc/passwd`, `/etc/shadow`, `/etc/gshadow`, `/etc/sudoers`, `/etc/sudoers.d/*`, or `.ssh/authorized_keys`, which may indicate account creation, privilege manipulation, or persistence mechanisms.

Read or write access to sensitive security configuration files outside of expected maintenance windows, package updates, or explicit administrator activity.

Reading shell history files (e.g., `/root/.bash_history`) or audit/authentication logs (`/var/log/auth.log`, `/var/log/secure`, `/var/log/audit/audit.log`) by non-administrative processes to harvest cleartext secrets or reconnoiter defensive logging.

An archive extraction process (zip, tar, or similar) opening a file for write whose resolved path — after following `../` path traversal segments embedded in the archive entry's own name — lies outside the intended extraction directory, especially when the resolved target is a sensitive system file such as `/etc/passwd`, `/etc/shadow`, `/etc/sudoers.d/*`, or a file under `/etc/cron.d`. This is the "Zip Slip" pattern: the archive itself, not the extracting process, is the attack payload, and the write typically appears as `O_CREAT|O_TRUNC|O_WRONLY` on a path whose original (pre-resolution) name contains repeated `../` components.

A web application process (e.g., an app server serving a static-asset or file-download route) opening a file for read whose path contains repeated `../` traversal segments derived from a request parameter, especially when the resolved target is a sensitive system file — and the file's content is then read and written back out (served or cached) to the requesting client. This is the read-side counterpart of Zip Slip: a request parameter meant to select a file within one directory is used unsanitized, letting it escape to arbitrary paths on the host.

Normal Patterns (Common False Positives)

Authentication-related processes (`login`, `sshd`, PAM modules, `unix_chkpwd`) reading `/etc/passwd`, `/etc/shadow`, or `/etc/gshadow` as part of normal user authentication and group membership checks.

The `sudo` command and `visudo` accessing `/etc/sudoers` and files under `/etc/sudoers.d/*` to evaluate or edit authorization rules.

Legitimate SSH clients and daemons (`ssh`, `sshd`, `ssh-agent`, `scp`, `sftp`) reading private keys (`id_rsa`, `id_ed25519`, `id_ecdsa`), `config`, or `authorized_keys` inside the active user's `.ssh/` directory.

Developer and cloud CLI tools reading their own credential files under the user's home directory: `git` reading `.git-credentials` or `.netrc`, `curl`/`ftp` reading `.netrc`, `pip`/`twine` reading `.pypirc`, `npm`/`yarn` reading `.npmrc`, `aws` CLI reading `.aws/credentials`, `kubectl`/`helm` reading `.kube/config`, and `docker`/`containerd` reading `.docker/config.json`.

System utilities, process monitors, or `systemd` components reading `/proc/<pid>/environ` (typically their own process environment or during legitimate diagnostics) or `/proc/cmdline` and `/proc/version` during boot and system inventory.

Package managers (`dpkg`, `apt`, `rpm`) and configuration management tools (such as Puppet, Chef, or Ansible) writing files under `/etc/modules-load.d/*` or `/etc/sudoers.d/*` during approved deployments and kernel/driver updates.

System backup processes or snapshot agents reading configuration and credential files for backup and recovery purposes.

Security scanning and compliance tools (e.g., Nessus, OpenVAS) performing controlled reads of sensitive files during authorized assessments.

The `passwd`, `gpasswd`, `usermod`, and `groupmod` utilities modifying `/etc/passwd`, `/etc/shadow`, or `/etc/gshadow` during legitimate account changes.

Archive extraction that stays entirely within the intended upload/extraction directory — every written file's resolved path remains a descendant of that directory, with no `../` segment in the archive entry name causing the path to escape it.

An application's static-asset or file-serving route resolving requested paths strictly within its configured base directory, with no `../` traversal segments appearing in the requested or resolved filesystem path.

Base Criticality Level

4 (High) – Improper access to sensitive system and credential files is often a precursor to, or direct evidence of, system compromise. Even read-only access can have severe consequences, as stolen credentials, SSH private keys, environment secrets, and cloud tokens frequently enable further escalation, persistence, and lateral movement.

Suggested Correlation

Alerts from this detection are especially high-risk when correlated with other attack stages:

An alert from `privilege_escalation` followed closely by sensitive file access (such as `/etc/shadow`, `/etc/gshadow`, `/etc/sudoers.d/*`, or `/proc/<pid>/environ` of root processes) is extremely suspicious and should be treated as critical, as it suggests the attacker is leveraging newly acquired privileges.

If sensitive file access — especially reads of `.ssh/*`, `.aws/credentials`, `.kube/config`, `.docker/config.json`, `.netrc`, `.git-credentials`, `.pypirc`, `.npmrc`, or `/proc/<pid>/environ` — is followed by `network_suspicious` activity, it strongly indicates exfiltration of stolen credentials or secrets.

Write access to `/etc/modules-load.d/*` should be correlated with `kernel_module_load` and `persistence_activity`, as together they indicate rootkit installation or persistent kernel-level tampering.

Correlation with `log_tampering` may indicate attempts to erase evidence of credential theft or unauthorized configuration changes.

When the access arrived through a traversal path, correlate by mechanism rather than by process: the same `../` technique appears in archive extraction, static-asset routes, and request format/extension handling, so a traversal detection in one component should prompt checking whether the same input source reaches others.

A traversal that *writes* to an identity or policy file (e.g., `/etc/passwd`, `/etc/sudoers.d/*`) should be escalated well above a traversal that reads one — the write establishes potential persistence and account creation, and should be correlated forward with `privilege_escalation` and with any subsequent authentication activity.

When viewed in sequence, sensitive file access alerts can provide clear insight into attacker intent and progression through the compromise lifecycle.
