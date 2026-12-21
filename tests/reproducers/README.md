# Reproduzíveis benignos dos sensores (Etapas 1 a 5)

Reproduzíveis em 64 bits (`reproduce_64.c`) e 32 bits (`reproduce_32.S`, syscalls `int 0x80` sem dependência de `libc6-i386`) para validar as etapas 1 a 5 de `PLANO_SHIRUDO_SENSORES.md`.

## Compilação

```bash
gcc -std=gnu11 -Wall -Wextra -O2 -o reproduce_64 tests/reproducers/reproduce_64.c
as --32 -o reproduce_32.o tests/reproducers/reproduce_32.S
ld -m elf_i386 -o reproduce_32 reproduce_32.o
```

## Casos e eventos esperados

| Caso | Sensor | Evento esperado (64 e 32 bits) |
|---|---|---|
| Abertura de `$HOME/.ssh/id_rsa` (absoluto e relativo `cd ~/.ssh && open("id_rsa")`) | `sensitive_file_access.bt` | `COMM: ... PID: ... UID: ... FLAGS: 0x... FILE: .../id_rsa` |
| Abertura de `/etc/shadow`, `/etc/gshadow`, `/etc/sudoers.d/*` | `sensitive_file_access.bt` | `COMM: ... FLAGS: 0x... FILE: /etc/...` |
| Escrita em `/etc/modules-load.d/*` | `sensitive_file_access.bt` | `COMM: ... FLAGS: 0x... FILE: /etc/modules-load.d/...` (somente escrita) |
| Abertura de `/proc/self/environ` | `sensitive_file_access.bt` | `COMM: ... FLAGS: 0x... FILE: /proc/<pid>/environ` |
| Abertura de `.ssh/id_ed25519`, `.ssh/id_ecdsa`, `.netrc`, `.git-credentials`, `.pypirc`, `.npmrc`, `.aws/credentials`, `.kube/config`, `.docker/config.json` | `sensitive_file_access.bt` | `COMM: ... FLAGS: 0x... FILE: ...` |
| Caminho com `../` | `sensitive_file_access.bt` | `COMM: ... FLAGS: 0x... FILE: ... [PATH_TRAVERSAL]` |
| TCP `connect` para `127.0.0.1:4444`, `127.0.0.1:15000`, `1.1.1.1:443`, `[::1]:4444`, `[2606:4700:4700::1111]:443` | `network_suspicious.bt` | `{"e":"net_conn","c":...,"p":...,"pp":...,"u":...,"fam":...,"ip":"...","port":...,"f":"..."}` |
| `AF_UNIX` `connect` para `/var/run/docker.sock` | `docker_socket_access.bt` | `{"evt":"docker_sock","comm":...,"pid":...,"ppid":...,"uid":...,"path":"/var/run/docker.sock"}` |
| `memfd_create` | `fileless_execution.bt` | `{"e":"fm","c":...,"p":...,"u":...,"n":...}` |
| `init_module` e `finit_module` | `kernel_module_load.bt` | `{"e":"kml","c":...,"p":...,"pp":...,"u":...}` |
| TCP `listen` em `127.0.0.1` (`listen4 <port>` / `l`) | `network_suspicious.bt` | `{"e":"net_listen","c":...,"p":...,"pp":...,"u":...,"fam":2,"port":...}` |
| `mprotect` com `PROT_EXEC` (`mprotect_exec` / `p`) | `fileless_execution.bt` | `{"e":"mem_exec","c":...,"p":...,"pp":...,"u":...,"op":"mprotect"}` |
| `mmap` com `PROT_WRITE\|PROT_EXEC` (`mmap_rwx` / `r`) | `fileless_execution.bt` | `{"e":"mem_exec","c":...,"p":...,"pp":...,"u":...,"op":"mmap_rwx"}` |
| Consulta DNS via `nslookup` para `127.0.0.53` (`cerise-dns-repro.invalid`) | `network_suspicious.bt` + `network_monitor` | `{"e":"dns_proc","c":"nslookup","p":...,"u":...,"sp":...}` correlacionado com `dns_query` no digest |
| Rajada de `chmod` (`mass_chmod <path> <count>` / `c <path>`) | `suspicious_exec.bt` | Primeiro evento `CHMOD_CALLED` + `{"e":"chmod_agg","c":...,"p":...,"pp":...,"u":...,"n":...,"first":...,"last":...}` |
