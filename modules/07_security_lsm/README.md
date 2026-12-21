# 7 Security LSM (Fase 2 — Kernel 6.8+ / Ubuntu 24.04)

Versoes LSM + BTF dos sensores de arquivo, execucao e persistencia projetadas para o guest da Fase 2 (`cerise-2404.qcow2`, kernel Linux >= 6.8 com `CONFIG_BPF_LSM=y`, `lsm=...,bpf` e `bpftrace >= 0.20`).

## O que resolve em relacao ao kernel 5.4

- **Caminho canonico absoluto** via `path($file->f_path)` e `path(args->path)` em hooks `lsm:file_open`, `lsm:bprm_check_security` e `lsm:path_chmod`, eliminando pontos cegos de caminho relativo e TOCTOU em `do_sys_open`/`do_fchmodat`.
- **Sem simbolos internos frageis** nem comparacoes binarias manuais de `dentry->d_name` (como os 986 LOC do `sensitive_file_access.bt` do 5.4).
- **Formato de saida 100% compativel** com `batch_digest.py`: nenhuma alteracao necessaria no parser.

## Sensores mantidos de `modules/07_security/`

Os demais sensores (`kernel_module_load.bt`, `dangerous_syscalls.bt`, `privilege_escalation.bt`, `network_suspicious.bt`, `fileless_execution.bt`, `docker_socket_access.bt`) permanecem compativeis; em particular, `kernel_module_load.bt` preserva hooks de entrada de syscall (`__x64_sys_init_module`, `__ia32_sys_init_module`, `__x64_sys_finit_module`, `__ia32_sys_finit_module`) para continuar registrando tentativas recusadas sob `kernel.modules_disabled=1`.
