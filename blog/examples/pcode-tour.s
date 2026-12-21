# pcode-tour.s - hand-written x86-64 fixture for the Ghidra P-code article.
#
# Each tour_* function isolates one instruction of interest so its raw P-code
# can be read on its own. pcode-tour.c holds the C half (loops, merges, and
# aliasing for high P-code). DumpPcodeTour.java dumps both into pcode-tour.txt.
#
# Build (LLVM 22, run in this directory; object files go to any scratch dir $TMP):
#
#   clang --target=x86_64-unknown-linux-gnu -c pcode-tour.s -o $TMP/tour-asm.o
#   clang --target=x86_64-unknown-linux-gnu -O1 -g -ffreestanding -fno-pic -fno-stack-protector -fno-asynchronous-unwind-tables -fdebug-compilation-dir=. -c pcode-tour.c -o $TMP/tour-c.o
#   ld.lld -static -nostdlib --build-id=none --image-base=0x400000 -e tour_entry -o pcode-tour.elf $TMP/tour-asm.o $TMP/tour-c.o

        .text

        .globl  tour_entry
        .type   tour_entry,@function
tour_entry:                             # ELF entry point: exit(0)
        xor     %edi,%edi
        mov     $60,%eax
        syscall
        .size   tour_entry,.-tour_entry

        .globl  tour_add8
        .type   tour_add8,@function
tour_add8:
        mov     %edi,%eax
        add     %sil,%al                # 8-bit add
        ret
        .size   tour_add8,.-tour_add8

        .globl  tour_add32
        .type   tour_add32,@function
tour_add32:
        mov     %edi,%eax
        add     %esi,%eax               # 32-bit add, zero-extends into RAX
        ret
        .size   tour_add32,.-tour_add32

        .globl  tour_mul
        .type   tour_mul,@function
tour_mul:
        mov     %rdi,%rax
        mul     %rsi                    # 64x64 -> 128-bit product in RDX:RAX
        ret
        .size   tour_mul,.-tour_mul

        .globl  tour_load
        .type   tour_load,@function
tour_load:
        mov     0x10(%rdi,%rsi,4),%eax  # scaled-index memory read
        ret
        .size   tour_load,.-tour_load

        .globl  tour_store
        .type   tour_store,@function
tour_store:
        mov     %esi,0x8(%rdi)          # memory write
        ret
        .size   tour_store,.-tour_store

        .globl  tour_bsf
        .type   tour_bsf,@function
tour_bsf:
        bsf     %rdi,%rax               # bit scan
        ret
        .size   tour_bsf,.-tour_bsf

        .globl  tour_cmpxchg
        .type   tour_cmpxchg,@function
tour_cmpxchg:
        mov     %rsi,%rax
        lock cmpxchg %rdx,(%rdi)        # compare-and-swap
        ret
        .size   tour_cmpxchg,.-tour_cmpxchg

        .globl  tour_rep_stos
        .type   tour_rep_stos,@function
tour_rep_stos:
        mov     %rdx,%rcx
        mov     %esi,%eax
        rep stosb                       # repeated store
        ret
        .size   tour_rep_stos,.-tour_rep_stos

        .globl  tour_cmov
        .type   tour_cmov,@function
tour_cmov:
        mov     %rdi,%rax
        cmp     %rsi,%rdi
        cmovl   %rsi,%rax               # conditional move
        ret
        .size   tour_cmov,.-tour_cmov

        .globl  tour_call
        .type   tour_call,@function
tour_call:
        call    tour_add32              # direct call
        ret
        .size   tour_call,.-tour_call

        .globl  tour_callind
        .type   tour_callind,@function
tour_callind:
        call    *%rdi                   # indirect call
        ret
        .size   tour_callind,.-tour_callind

        .globl  tour_switch
        .type   tour_switch,@function
tour_switch:
        cmp     $3,%rdi
        ja      .Ltour_switch_default
        jmp     *tour_switch_table(,%rdi,8)     # indirect jump through a table
.Ltour_switch_case0:
        mov     $10,%eax
        ret
.Ltour_switch_case1:
        mov     $20,%eax
        ret
.Ltour_switch_case2:
        mov     $30,%eax
        ret
.Ltour_switch_case3:
        mov     $40,%eax
        ret
.Ltour_switch_default:
        mov     $-1,%eax
        ret
        .size   tour_switch,.-tour_switch

        .globl  tour_syscall
        .type   tour_syscall,@function
tour_syscall:
        mov     $39,%eax
        syscall                         # getpid
        ret
        .size   tour_syscall,.-tour_syscall

        .globl  tour_first
        .type   tour_first,@function
tour_first:
        mov     $4,%eax
        ret
        .size   tour_first,.-tour_first

        .globl  tour_second
        .type   tour_second,@function
tour_second:
        mov     $9,%eax
        ret
        .size   tour_second,.-tour_second

        .section .rodata,"a",@progbits
        .p2align 3
        .type   tour_switch_table,@object
tour_switch_table:
        .quad   .Ltour_switch_case0
        .quad   .Ltour_switch_case1
        .quad   .Ltour_switch_case2
        .quad   .Ltour_switch_case3
        .size   tour_switch_table,.-tour_switch_table
