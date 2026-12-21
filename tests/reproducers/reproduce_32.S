.section .rodata
memfd_name:
    .asciz "cerise_repro32"
empty_str:
    .asciz ""
dummy_mod:
    .byte 0, 0, 0, 0

sockaddr_v4_susp:
    .word 2
    .byte 0x11, 0x5c
    .byte 127, 0, 0, 1
    .zero 8

sockaddr_v4_high:
    .word 2
    .byte 0x3a, 0x98
    .byte 127, 0, 0, 1
    .zero 8

sockaddr_v4_ext:
    .word 2
    .byte 0x01, 0xbb
    .byte 1, 1, 1, 1
    .zero 8

sockaddr_v6_susp:
    .word 10
    .byte 0x11, 0x5c
    .long 0
    .byte 0,0,0,0, 0,0,0,0, 0,0,0,0, 0,0,0,1
    .long 0

sockaddr_v6_ext:
    .word 10
    .byte 0x01, 0xbb
    .long 0
    .byte 0x26,0x06,0x47,0x00, 0x47,0x00,0x00,0x00, 0x00,0x00,0x00,0x00, 0x00,0x00,0x11,0x11
    .long 0

sockaddr_docker:
    .word 1
    .asciz "/var/run/docker.sock"
    .zero 88

sockaddr_v4_listen:
    .word 2
    .byte 0x00, 0x00
    .byte 127, 0, 0, 1
    .zero 8

.section .text
.globl _start
_start:
    movl (%esp), %eax
    cmpl $2, %eax
    jl exit_err
    movl 8(%esp), %esi
    movzbl (%esi), %edx
    movl 12(%esp), %edi

    cmpl $'o', %edx
    je do_open_ro
    cmpl $'w', %edx
    je do_open_wr
    cmpl $'4', %edx
    je do_v4_susp
    cmpl $'h', %edx
    je do_v4_high
    cmpl $'g', %edx
    je do_v4_ext
    cmpl $'6', %edx
    je do_v6_susp
    cmpl $'v', %edx
    je do_v6_ext
    cmpl $'u', %edx
    je do_unix
    cmpl $'m', %edx
    je do_memfd
    cmpl $'i', %edx
    je do_init_mod
    cmpl $'f', %edx
    je do_finit_mod
    cmpl $'l', %edx
    je do_listen4
    cmpl $'p', %edx
    je do_mprotect_exec
    cmpl $'r', %edx
    je do_mmap_rwx
    cmpl $'c', %edx
    je do_mass_chmod
    jmp exit_err

do_open_ro:
    movl $5, %eax
    movl %edi, %ebx
    xorl %ecx, %ecx
    xorl %edx, %edx
    int $0x80
    testl %eax, %eax
    js exit_ok
    movl %eax, %ebx
    movl $6, %eax
    int $0x80
    jmp exit_ok

do_open_wr:
    movl $5, %eax
    movl %edi, %ebx
    movl $0x241, %ecx
    movl $0600, %edx
    int $0x80
    testl %eax, %eax
    js exit_ok
    movl %eax, %ebx
    movl $6, %eax
    int $0x80
    jmp exit_ok

do_v4_susp:
    leal sockaddr_v4_susp, %ecx
    movl $2, %ebx
    movl $16, %edx
    jmp do_tcp_connect

do_v4_high:
    leal sockaddr_v4_high, %ecx
    movl $2, %ebx
    movl $16, %edx
    jmp do_tcp_connect

do_v4_ext:
    leal sockaddr_v4_ext, %ecx
    movl $2, %ebx
    movl $16, %edx
    jmp do_tcp_connect

do_v6_susp:
    leal sockaddr_v6_susp, %ecx
    movl $10, %ebx
    movl $28, %edx
    jmp do_tcp_connect

do_v6_ext:
    leal sockaddr_v6_ext, %ecx
    movl $10, %ebx
    movl $28, %edx
    jmp do_tcp_connect

do_tcp_connect:
    pushl %edx
    pushl %ecx
    movl $359, %eax
    movl $0x801, %ecx
    xorl %edx, %edx
    int $0x80
    popl %ecx
    popl %edx
    testl %eax, %eax
    js exit_ok
    movl %eax, %ebx
    movl $362, %eax
    int $0x80
    movl $6, %eax
    int $0x80
    jmp exit_ok

do_unix:
    movl $359, %eax
    movl $1, %ebx
    movl $1, %ecx
    xorl %edx, %edx
    int $0x80
    testl %eax, %eax
    js exit_ok
    movl %eax, %ebx
    leal sockaddr_docker, %ecx
    movl $110, %edx
    movl $362, %eax
    int $0x80
    movl $6, %eax
    int $0x80
    jmp exit_ok

do_memfd:
    movl $356, %eax
    leal memfd_name, %ebx
    xorl %ecx, %ecx
    int $0x80
    testl %eax, %eax
    js exit_ok
    movl %eax, %ebx
    movl $6, %eax
    int $0x80
    jmp exit_ok

do_init_mod:
    movl $128, %eax
    leal dummy_mod, %ebx
    movl $4, %ecx
    leal empty_str, %edx
    int $0x80
    jmp exit_ok

do_finit_mod:
    movl $5, %eax
    movl %edi, %ebx
    xorl %ecx, %ecx
    xorl %edx, %edx
    int $0x80
    testl %eax, %eax
    js exit_ok
    movl %eax, %ebx
    movl $350, %eax
    leal empty_str, %ecx
    xorl %edx, %edx
    int $0x80
    movl $6, %eax
    int $0x80
    jmp exit_ok

do_listen4:
    movl $359, %eax
    movl $2, %ebx
    movl $1, %ecx
    xorl %edx, %edx
    int $0x80
    testl %eax, %eax
    js exit_ok
    movl %eax, %ebx
    leal sockaddr_v4_listen, %ecx
    movl $16, %edx
    movl $361, %eax
    int $0x80
    testl %eax, %eax
    js do_listen4_close
    movl $1, %ecx
    movl $363, %eax
    int $0x80
do_listen4_close:
    movl $6, %eax
    int $0x80
    jmp exit_ok

do_mprotect_exec:
    movl $192, %eax
    xorl %ebx, %ebx
    movl $4096, %ecx
    movl $3, %edx
    movl $0x22, %esi
    movl $-1, %edi
    xorl %ebp, %ebp
    int $0x80
    cmpl $-4095, %eax
    jae exit_ok
    movl %eax, %ebx
    movl $4096, %ecx
    movl $5, %edx
    movl $125, %eax
    int $0x80
    movl $91, %eax
    int $0x80
    jmp exit_ok

do_mmap_rwx:
    movl $192, %eax
    xorl %ebx, %ebx
    movl $4096, %ecx
    movl $7, %edx
    movl $0x22, %esi
    movl $-1, %edi
    xorl %ebp, %ebp
    int $0x80
    cmpl $-4095, %eax
    jae exit_ok
    movl %eax, %ebx
    movl $4096, %ecx
    movl $91, %eax
    int $0x80
    jmp exit_ok

do_mass_chmod:
    testl %edi, %edi
    jz exit_err
    movl $500, %esi
do_mass_chmod_loop:
    movl $15, %eax
    movl %edi, %ebx
    movl $0600, %ecx
    int $0x80
    decl %esi
    jnz do_mass_chmod_loop
    jmp exit_ok

exit_ok:
    movl $1, %eax
    xorl %ebx, %ebx
    int $0x80

exit_err:
    movl $1, %eax
    movl $2, %ebx
    int $0x80

.section .note.GNU-stack,"",@progbits
