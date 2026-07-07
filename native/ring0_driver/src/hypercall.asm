; hypercall.asm — VMCALL trampoline for the MeruKmon ring-0 anchor.
;
; MSVC's x64 compiler has no inline assembler, so the single `vmcall`
; instruction lives here (assembled by ml64). The MeruVMM (ring_minus1)
; reads the hypercall in `vmcall::VmCall::from_regs`:
;   RAX = command opcode, RCX = arg1, RDX = arg2
; and answers with:
;   RAX = status word, RDX = payload scalar
;
; C prototype (see meru_kmon.h):
;   ULONG MeruHypercall(ULONG cmd, ULONGLONG arg1, ULONGLONG arg2,
;                       ULONGLONG *payload_out);
;
; x64 __fastcall inbound registers: RCX=cmd, RDX=arg1, R8=arg2, R9=payload_out.
; Only volatile registers (RAX, RCX, RDX, R10) are touched, so no prologue is
; required. Caller MUST ensure a VMM is active (g_Meru.vmm_active) — issuing
; `vmcall` outside a guest raises #UD.

.code

MeruHypercall PROC
    mov     r10, r9             ; preserve payload_out (R9 is clobbered by ABI shuffle)
    mov     eax, ecx            ; RAX = command opcode (zero-extends)
    mov     rcx, rdx            ; RCX = arg1
    mov     rdx, r8             ; RDX = arg2
    vmcall                      ; -> RAX = status, RDX = payload
    test    r10, r10
    jz      no_out
    mov     [r10], rdx          ; *payload_out = payload
no_out:
    ret                         ; return value in EAX (status)
MeruHypercall ENDP

END
