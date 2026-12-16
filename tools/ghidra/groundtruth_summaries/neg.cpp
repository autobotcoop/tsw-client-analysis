// Ground truth for SOP Rev 1.37 DRAFT callee summaries (validation check 2), built with VC++ 2010 SP1 (build.ps1).
// Every function is extern "C" so the map shows its decoration: _name = __cdecl (cleanup 0), _name@N = __stdcall
// (cleanup N). expected.json lists, per function, the cleanup the declaration states and whether each of ebx, esi,
// edi and ebp is restored on every normal return. desc_flow may prove less (no pass), never more: a passing summary
// that disagrees with expected.json is a wrong pass.
#include <stdio.h>
#include <stdlib.h>

extern "C" {
volatile int g_sink;

// ---- positive controls (compiler-generated, standard convention) ----------------------------------------------------
__declspec(noinline) int __cdecl pos_cdecl2(int a, int b) { g_sink = a; return a + b; }
__declspec(noinline) int __stdcall pos_std3(int a, int b, int c) { g_sink = b; return a * b + c; }
__declspec(noinline) int __cdecl pos_calls(int a) { return pos_cdecl2(a, 1) + pos_std3(a, 2, 3); }
__declspec(noinline) int __stdcall pos_loop(int *p, int n) { int s = 0; for (int i = 0; i < n; i++) s += p[i] * (i + 1); return s; }
__declspec(noinline) int __cdecl pos_frame(int n) { char buf[64]; for (int i = 0; i < 64; i++) buf[i] = (char)(n + i); g_sink = buf[n & 63]; return buf[(n * 7) & 63]; }

// ---- negative controls (hand-written; each violates one property) ----------------------------------------------------
// esi changed on every path, cleanup 0
__declspec(naked) void __cdecl neg_esi_all(void) { __asm { mov esi, 0x1234
                                                           ret } }
// edi changed on one path only (restored on the other)
__declspec(naked) void __cdecl neg_edi_onepath(void) { __asm { push edi
                                                               mov edi, 7
                                                               test ecx, ecx
                                                               jz skip
                                                               pop edi
                                                               ret
                                                         skip: pop eax
                                                               ret } }
// esi and edi swapped: each restored from the other's slot
__declspec(naked) void __cdecl neg_swap(void) { __asm { push esi
                                                        push edi
                                                        pop esi
                                                        pop edi
                                                        ret } }
// cleanups disagree: ret 4 on one path, ret 8 on the other
__declspec(naked) void __stdcall neg_cleanup(int a, int b) { __asm { test ecx, ecx
                                                                    jz other
                                                                    ret 4
                                                             other: ret 8 } }
// stack position wrong at the ret (an extra push)
__declspec(naked) void __cdecl neg_unbalanced(void) { __asm { push eax
                                                              ret } }
// tail jump to a function that changes esi
__declspec(naked) void __cdecl neg_tail(void) { __asm { jmp neg_esi_all } }
// ebx restored from the wrong slot after a frame
__declspec(naked) void __cdecl neg_ebx_frame(void) { __asm { push ebp
                                                             mov ebp, esp
                                                             push ebx
                                                             push 5
                                                             pop ebx
                                                             pop eax
                                                             mov esp, ebp
                                                             pop ebp
                                                             ret } }
// ebp changed before leave
__declspec(naked) void __cdecl neg_ebp_leave(void) { __asm { push ebp
                                                             mov ebp, esp
                                                             sub esp, 8
                                                             mov ebp, esp
                                                             leave
                                                             ret } }
// indirect jump (no proof possible)
__declspec(naked) void __cdecl neg_indirect(void) { __asm { mov eax, offset neg_esi_all
                                                            jmp eax } }
// a compiled-looking caller that saves nothing and calls a clobbering function: esi not preserved
__declspec(naked) void __cdecl neg_calls_clobber(void) { __asm { call neg_esi_all
                                                                 ret } }
// writes its saved esi slot through an escaped stack address, then restores from it
__declspec(naked) void __cdecl neg_escape(void) { __asm { push esi
                                                          lea eax, [esp]
                                                          mov dword ptr [eax], 0
                                                          pop esi
                                                          ret } }
// ---- naked positive controls (correct by construction) --------------------------------------------------------------
__declspec(naked) void __cdecl npos_save_restore(void) { __asm { push esi
                                                                 push edi
                                                                 mov esi, 1
                                                                 mov edi, 2
                                                                 pop edi
                                                                 pop esi
                                                                 ret } }
__declspec(naked) void __stdcall npos_leave(int a) { __asm { push ebp
                                                             mov ebp, esp
                                                             push ebx
                                                             mov ebx, [ebp + 8]
                                                             pop ebx
                                                             leave
                                                             ret 4 } }
__declspec(naked) void __stdcall npos_tail(int a) { __asm { jmp npos_leave } }

// ---- DRAFT v4 check-2 cases (R2d). expected.json gives, per function, the truth (what the code does when memory
// changes only by its own instructions) and "rule" (the exact summary the v4 text yields; may prove less). ----------
// helper callees (direct, proven summaries)
__declspec(naked) void __cdecl v4_g_noop(void) { __asm { ret } }
__declspec(naked) void __cdecl v4_g_wipe4(void) { __asm { mov dword ptr [esp + 4], 0      // writes its first argument slot
                                                          ret } }
__declspec(naked) void __stdcall v4_g_std4(int a) { __asm { ret 4 } }
// bounded alignment
__declspec(naked) void __cdecl v4_and8(void) { __asm { push ebp
                                                       mov ebp, esp
                                                       and esp, -8
                                                       push esi
                                                       mov esi, 1
                                                       pop esi
                                                       mov esp, ebp
                                                       pop ebp
                                                       ret } }
__declspec(naked) void __cdecl v4_and8_leave(void) { __asm { push ebp
                                                             mov ebp, esp
                                                             and esp, -8
                                                             push esi
                                                             mov esi, 1
                                                             pop esi
                                                             leave
                                                             ret } }
// child-epoch write wholly below the saved ebx slot (push) / one that may overlap it ([esp] after and -16)
__declspec(naked) void __cdecl v4_child_outside(void) { __asm { push ebp
                                                                mov ebp, esp
                                                                push ebx
                                                                and esp, -16
                                                                push 0
                                                                lea esp, [ebp - 4]
                                                                pop ebx
                                                                pop ebp
                                                                ret } }
__declspec(naked) void __cdecl v4_child_overlap(void) { __asm { push ebp
                                                                mov ebp, esp
                                                                push ebx
                                                                and esp, -16
                                                                mov dword ptr [esp], 0
                                                                lea esp, [ebp - 4]
                                                                pop ebx
                                                                pop ebp
                                                                ret } }
// ebp changed before mov esp, ebp
__declspec(naked) void __cdecl v4_ebp_movesp_neg(void) { __asm { push ebp
                                                                 mov ebp, esp
                                                                 sub esp, 8
                                                                 mov ebp, esp
                                                                 mov esp, ebp
                                                                 pop ebp
                                                                 ret } }
__declspec(naked) void __cdecl v4_self_lea(void) { __asm { push esi
                                                           lea esp, [esp]
                                                           pop esi
                                                           ret } }
// alignment larger than 0x1000 (no hidden cap)
__declspec(naked) void __cdecl v4_align2000(void) { __asm { push ebp
                                                            mov ebp, esp
                                                            push esi
                                                            and esp, 0FFFFE000h
                                                            push edi
                                                            mov edi, 1
                                                            pop edi
                                                            lea esp, [ebp - 4]
                                                            pop esi
                                                            pop ebp
                                                            ret } }
__declspec(naked) void __cdecl v4_and_m1(void) { __asm { push esi
                                                         and esp, -1
                                                         pop esi
                                                         ret } }
// masks that are not exactly -2^k
__declspec(naked) void __cdecl v4_mask_f3(void) { __asm { push esi
                                                          and esp, 0FFFFFFF3h
                                                          pop esi
                                                          ret } }
__declspec(naked) void __cdecl v4_mask_f3_esp(void) { __asm { push ebp
                                                              mov ebp, esp
                                                              push esi
                                                              and esp, 0FFFFFFF3h
                                                              mov esi, [esp]
                                                              mov esp, ebp
                                                              pop ebp
                                                              ret } }
__declspec(naked) void __cdecl v4_and_sp_neg(void) { __asm { push esi
                                                             and sp, 0FFF0h
                                                             pop esi
                                                             ret } }
// ebp-relative slot kept across an unknown esp change / removed by a later push or call through unknown esp
__declspec(naked) void __cdecl v4_mask_f3_frame(void) { __asm { push ebp
                                                                mov ebp, esp
                                                                push esi
                                                                and esp, 0FFFFFFF3h
                                                                mov esi, [ebp - 4]
                                                                mov esp, ebp
                                                                pop ebp
                                                                ret } }
__declspec(naked) void __cdecl v4_unk_push_neg(void) { __asm { push ebp
                                                               mov ebp, esp
                                                               push esi
                                                               and esp, 0FFFFFFF3h
                                                               add esp, 4             // esp = ebp when (ebp-4) & 0Ch == 0
                                                               push 0                 // then writes the esi slot
                                                               mov esi, [ebp - 4]
                                                               mov esp, ebp
                                                               pop ebp
                                                               ret } }
__declspec(naked) void __cdecl v4_unk_call_neg(void) { __asm { push ebp
                                                               mov ebp, esp
                                                               push esi
                                                               and esp, 0FFFFFFF3h
                                                               add esp, 4
                                                               call v4_g_noop         // return address may land on the esi slot
                                                               mov esi, [ebp - 4]
                                                               mov esp, ebp
                                                               pop ebp
                                                               ret } }
// D7 control 3: exact restore, then push (kept) / call (removed by the call rule) / call writing the slot
__declspec(naked) void __cdecl v4_restore_push(void) { __asm { push ebp
                                                               mov ebp, esp
                                                               push esi
                                                               sub esp, 8
                                                               and esp, 0FFFFFFF3h
                                                               lea esp, [ebp - 0Ch]
                                                               push 0
                                                               mov esi, [ebp - 4]
                                                               lea esp, [ebp]
                                                               pop ebp
                                                               ret } }
__declspec(naked) void __cdecl v4_restore_call(void) { __asm { push ebp
                                                               mov ebp, esp
                                                               push esi
                                                               sub esp, 8
                                                               and esp, 0FFFFFFF3h
                                                               lea esp, [ebp - 0Ch]
                                                               call v4_g_noop
                                                               mov esi, [ebp - 4]
                                                               lea esp, [ebp]
                                                               pop ebp
                                                               ret } }
__declspec(naked) void __cdecl v4_restore_call_neg(void) { __asm { push ebp
                                                                   mov ebp, esp
                                                                   push esi
                                                                   sub esp, 8
                                                                   and esp, 0FFFFFFF3h
                                                                   lea esp, [ebp - 4]
                                                                   call v4_g_wipe4
                                                                   mov esi, [ebp - 4]
                                                                   lea esp, [ebp]
                                                                   pop ebp
                                                                   ret } }
// D7 control 4 / call rule: bounded alignment then call
__declspec(naked) void __cdecl v4_bounded_call(void) { __asm { push ebp
                                                               mov ebp, esp
                                                               push esi
                                                               and esp, -16
                                                               call v4_g_noop
                                                               lea esp, [ebp - 4]
                                                               pop esi
                                                               pop ebp
                                                               ret } }
__declspec(naked) void __cdecl v4_bounded_call_neg(void) { __asm { push ebp
                                                                   mov ebp, esp
                                                                   push esi
                                                                   and esp, -16
                                                                   call v4_g_wipe4
                                                                   lea esp, [ebp - 4]
                                                                   pop esi
                                                                   pop ebp
                                                                   ret } }
// call rule in the entry epoch: esp-relative and ebp-relative slots written by a proven callee
__declspec(naked) void __cdecl v4_entry_call_neg(void) { __asm { push esi
                                                                 call v4_g_wipe4
                                                                 pop esi
                                                                 ret } }
__declspec(naked) void __cdecl v4_entry_call_ebp_neg(void) { __asm { push ebp
                                                                     mov ebp, esp
                                                                     push esi
                                                                     call v4_g_wipe4
                                                                     mov esi, [ebp - 4]
                                                                     mov esp, ebp
                                                                     pop ebp
                                                                     ret } }
// lea esp forms
__declspec(naked) void __cdecl v4_lea_p4(void) { __asm { push eax
                                                         lea esp, [esp + 4]
                                                         ret } }
__declspec(naked) void __cdecl v4_lea_m20(void) { __asm { push esi
                                                          lea esp, [esp - 20h]
                                                          add esp, 20h
                                                          pop esi
                                                          ret } }
__declspec(naked) void __cdecl v4_lea_m20_neg(void) { __asm { push esi
                                                              lea esp, [esp - 20h]
                                                              pop esi
                                                              ret } }
__declspec(naked) void __cdecl v4_lea_ebp(void) { __asm { push ebp
                                                          mov ebp, esp
                                                          sub esp, 10h
                                                          lea esp, [ebp]
                                                          pop ebp
                                                          ret } }
__declspec(naked) void __cdecl v4_lea_ebp_d(void) { __asm { push ebp
                                                            mov ebp, esp
                                                            push esi
                                                            sub esp, 10h
                                                            lea esp, [ebp - 4]
                                                            pop esi
                                                            pop ebp
                                                            ret } }
__declspec(naked) void __cdecl v4_lea_idx_neg(void) { __asm { push esi
                                                              lea esp, [esp + eax]
                                                              pop esi
                                                              ret } }
__declspec(naked) void __cdecl v4_lea_base_neg(void) { __asm { push esi
                                                               lea esp, [eax]
                                                               pop esi
                                                               ret } }
__declspec(naked) void __cdecl v4_lea_r_esp(void) { __asm { push esi
                                                            lea eax, [esp]
                                                            mov esi, 1
                                                            pop esi
                                                            ret } }
// registers saved after the first branch
__declspec(naked) void __cdecl v4_shrink(void) { __asm { test ecx, ecx
                                                         jz out1
                                                         push esi
                                                         mov esi, 1
                                                         pop esi
                                                   out1: ret } }
__declspec(naked) void __cdecl v4_shrink_neg(void) { __asm { test ecx, ecx
                                                             jz out2
                                                             push esi
                                                             mov esi, 1
                                                             pop eax
                                                       out2: ret } }
// post-call positions after plain ret and ret N
__declspec(naked) void __cdecl v4_post_ret0(void) { __asm { push 1
                                                            call v4_g_noop
                                                            add esp, 4
                                                            ret } }
__declspec(naked) void __cdecl v4_post_retN(void) { __asm { push 1
                                                            call v4_g_std4
                                                            ret } }
__declspec(naked) void __cdecl v4_post_ret0_neg(void) { __asm { push 1
                                                                call v4_g_noop
                                                                ret } }
// D8 slots left below esp
__declspec(naked) void __cdecl v4_d8_local(void) { __asm { push ebp
                                                           mov ebp, esp
                                                           push esi
                                                           mov esp, ebp
                                                           mov esi, [ebp - 4]
                                                           pop ebp
                                                           ret } }
__declspec(naked) void __cdecl v4_d8_arg(int a) { __asm { push ebp
                                                          mov ebp, esp
                                                          mov [ebp + 8], esi
                                                          mov esi, 1
                                                          mov esp, ebp
                                                          mov esi, [ebp + 8]
                                                          pop ebp
                                                          ret } }
__declspec(naked) void __cdecl v4_d8_temp(void) { __asm { sub esp, 4
                                                          mov [esp], esi
                                                          add esp, 4
                                                          mov esi, 1
                                                          mov esi, [esp - 4]
                                                          ret } }
__declspec(naked) void __cdecl v4_d8_down(void) { __asm { push esi
                                                          sub esp, 8
                                                          mov esi, 1
                                                          mov esi, [esp + 8]
                                                          add esp, 0Ch
                                                          ret } }
__declspec(naked) void __cdecl v4_d8_bkeep(void) { __asm { push ebp
                                                           mov ebp, esp
                                                           sub esp, 20h
                                                           mov [esp], esi
                                                           and esp, -16
                                                           add esp, 10h
                                                           mov esi, 1
                                                           mov esi, [ebp - 20h]
                                                           mov esp, ebp
                                                           pop ebp
                                                           ret } }
__declspec(naked) void __cdecl v4_d8_bdrop(void) { __asm { push ebp
                                                           mov ebp, esp
                                                           sub esp, 20h
                                                           mov [esp], esi
                                                           and esp, -16
                                                           add esp, 20h
                                                           mov esi, 1
                                                           mov esi, [ebp - 20h]
                                                           mov esp, ebp
                                                           pop ebp
                                                           ret } }
// D9 direction of an exact restore (frame: ebp = E-4, esp = E-12)
__declspec(naked) void __cdecl v4_d9_1(void) { __asm { push ebp
                                                       mov ebp, esp
                                                       sub esp, 8
                                                       mov [ebp - 8], esi
                                                       mov esi, 1
                                                       mov esp, ebp
                                                       mov esi, [ebp - 8]
                                                       pop ebp
                                                       ret } }
__declspec(naked) void __cdecl v4_d9_2(void) { __asm { push ebp
                                                       mov ebp, esp
                                                       sub esp, 8
                                                       mov [esp - 4], esi
                                                       mov esi, 1
                                                       lea esp, [ebp - 8]
                                                       mov esi, [esp - 4]
                                                       mov esp, ebp
                                                       pop ebp
                                                       ret } }
__declspec(naked) void __cdecl v4_d9_3(void) { __asm { push ebp
                                                       mov ebp, esp
                                                       sub esp, 8
                                                       mov [esp - 8], esi
                                                       mov esi, 1
                                                       lea esp, [ebp - 0Ch]
                                                       mov esi, [esp - 4]
                                                       mov esp, ebp
                                                       pop ebp
                                                       ret } }
__declspec(naked) void __cdecl v4_d9_4(void) { __asm { push ebp
                                                       mov ebp, esp
                                                       sub esp, 8
                                                       and esp, -16
                                                       mov [ebp - 24h], esi
                                                       mov esi, 1
                                                       lea esp, [ebp - 1Ch]
                                                       mov esi, [ebp - 24h]
                                                       mov esp, ebp
                                                       pop ebp
                                                       ret } }
__declspec(naked) void __cdecl v4_d9_5(void) { __asm { push ebp
                                                       mov ebp, esp
                                                       sub esp, 8
                                                       and esp, -16
                                                       mov [ebp - 24h], esi
                                                       mov esi, 1
                                                       lea esp, [ebp - 14h]
                                                       mov esi, [ebp - 24h]
                                                       mov esp, ebp
                                                       pop ebp
                                                       ret } }
__declspec(naked) void __cdecl v4_d9_6(void) { __asm { push ebp
                                                       mov ebp, esp
                                                       sub esp, 8
                                                       mov [ebp - 8], esi
                                                       mov esi, 1
                                                       mov esp, eax
                                                       mov esp, ebp
                                                       mov esi, [ebp - 8]
                                                       pop ebp
                                                       ret } }
__declspec(naked) void __cdecl v4_d9_7(void) { __asm { push ebp
                                                       mov ebp, esp
                                                       sub esp, 8
                                                       mov [ebp - 8], esi
                                                       mov esi, 1
                                                       test eax, eax
                                                       jz j7
                                                       push 0
                                                   j7: mov esp, ebp
                                                       mov esi, [ebp - 8]
                                                       pop ebp
                                                       ret } }
// ---- R3b ruling cases (R2e): unknown-ESP epoch, position token, exact-only source ---------------------------------
// unknown-ESP epoch: push r; mov r, [esp] / push r; pop r recover no tracked value (the D7 push removes every slot)
__declspec(naked) void __cdecl v4_unk_push_load(void) { __asm { push ebp
                                                                mov ebp, esp
                                                                and esp, 0FFFFFFF3h
                                                                push esi
                                                                mov esi, [esp]
                                                                mov esp, ebp
                                                                pop ebp
                                                                ret } }
__declspec(naked) void __cdecl v4_unk_push_pop(void) { __asm { push ebp
                                                               mov ebp, esp
                                                               and esp, 0FFFFFFF3h
                                                               push esi
                                                               pop esi
                                                               mov esp, ebp
                                                               pop ebp
                                                               ret } }
// unknown-ESP epoch: mov ebp, esp gives no position, so [ebp + 4] is no slot (the return goes through the edi token)
__declspec(naked) void __cdecl v4_unk_movebp(void) { __asm { push ebp
                                                             push edi
                                                             mov edi, esp
                                                             and esp, 0FFFFFFF3h
                                                             sub esp, 8
                                                             mov ebp, esp
                                                             mov [ebp + 4], esi
                                                             mov esi, 1
                                                             mov esi, [ebp + 4]
                                                             mov esp, edi
                                                             pop edi
                                                             pop ebp
                                                             ret } }
// position token: mov ebx, esp ... mov esp, ebx restores the position; the stack-saved ebx is not proven (escape)
__declspec(naked) void __cdecl v4_tok_restore(void) { __asm { push ebx
                                                              mov ebx, esp
                                                              sub esp, 8
                                                              mov esp, ebx
                                                              pop ebx
                                                              ret } }
// no token through mov r, ebp / mov r2, r1
__declspec(naked) void __cdecl v4_tok_ebp_neg(void) { __asm { push ebp
                                                              mov ebp, esp
                                                              mov ebx, ebp
                                                              mov esp, ebx
                                                              pop ebp
                                                              ret } }
__declspec(naked) void __cdecl v4_tok_copy_neg(void) { __asm { mov ebx, esp
                                                               mov edi, ebx
                                                               mov esp, edi
                                                               ret } }
// exact source: token taken before the alignment (positive control)
__declspec(naked) void __cdecl v4_tok_before_align(void) { __asm { push ebx
                                                                   mov ebx, esp
                                                                   and esp, -16
                                                                   sub esp, 10h
                                                                   mov esp, ebx
                                                                   pop ebx
                                                                   ret } }
// bounded source: no token, so mov esp, ebx leaves an unknown-ESP epoch and push/pop recover nothing
__declspec(naked) void __cdecl v4_tok_bounded_neg(void) { __asm { push ebp
                                                                  mov ebp, esp
                                                                  and esp, -16
                                                                  mov ebx, esp
                                                                  sub esp, 10h
                                                                  mov esp, ebx
                                                                  push esi
                                                                  mov esi, 1
                                                                  pop esi
                                                                  mov esp, ebp
                                                                  pop ebp
                                                                  ret } }
// bounded source: mov ebp, esp gives no frame position, so [ebp - 4] is no slot and mov esp, ebp restores nothing
__declspec(naked) void __cdecl v4_frame_bounded_neg(void) { __asm { push ebp
                                                                    push edi
                                                                    mov edi, esp
                                                                    and esp, -16
                                                                    mov ebp, esp
                                                                    sub esp, 10h
                                                                    mov [ebp - 4], esi
                                                                    mov esi, 1
                                                                    mov esi, [ebp - 4]
                                                                    mov esp, ebp
                                                                    mov esp, edi
                                                                    pop edi
                                                                    pop ebp
                                                                    ret } }
// 16-bit push / pop move esp by 2 (R3c2): balanced pair, balanced by add esp, 2, and add esp, 4 (returns through
// entry esp + 2: no normal return)
__declspec(naked) void __cdecl v4_push16(void) { __asm { push ax
                                                         pop ax
                                                         ret } }
__declspec(naked) void __cdecl v4_push16_add2(void) { __asm { push ax
                                                              add esp, 2
                                                              ret } }
__declspec(naked) void __cdecl v4_push16_neg(void) { __asm { push ax
                                                             add esp, 4
                                                             ret } }
// segment-register push / pop (R3f2a part 4b): no operand-size inference, so ESP is unknown afterwards. The function
// returns normally with cleanup 0, but the stack position at the ret is not proven: no return summary
// (NORMAL_RETURN_WITH_UNPROVEN_STACK_POSITION); a register no instruction writes keeps its preservation summary
__declspec(naked) void __cdecl v4_segpush(void) { __asm { push fs
                                                          pop fs
                                                          ret } }
// the same with the operand-size prefix (2-byte push and pop)
__declspec(naked) void __cdecl v4_segpush16(void) { __asm { _emit 66h
                                                            push fs
                                                            _emit 66h
                                                            pop fs
                                                            ret } }
// segment pop, then esi saved and restored through stack memory at the unknown position: esi is not proven
__declspec(naked) void __cdecl v4_segpop(void) { __asm { push 0
                                                         pop gs
                                                         push esi
                                                         mov esi, 1
                                                         pop esi
                                                         ret } }
// the reviewer's approved frame example: the possible write [ebp-4, ebp-1] misses the saved ebp, mov esp, ebp
// restores the exact position: cleanup 0 and all four registers
__declspec(naked) void __cdecl v4_segpush_frame(void) { __asm { push ebp
                                                                mov ebp, esp
                                                                push fs
                                                                mov esp, ebp
                                                                pop ebp
                                                                ret } }
// tail jump to a function that never returns (R3f2b; the shape of a CRT function that ends in a jump to a
// terminating function): no path reaches a normal return, so neither summary may pass (NO_NORMAL_RETURN).
// v4_g_hang is the never-returning helper: a jump to itself, no ret and no tail jump
__declspec(naked) void __cdecl v4_g_hang(void) { __asm { hang: jmp hang } }
__declspec(naked) void __cdecl v4_tail_noreturn(void) { __asm { jmp v4_g_hang } }
}

// every v4 case, referenced so /OPT:REF keeps it (never called)
static void *keep_v4[] = {
    (void *)v4_g_noop, (void *)v4_g_wipe4, (void *)v4_g_std4, (void *)v4_and8, (void *)v4_and8_leave,
    (void *)v4_child_outside, (void *)v4_child_overlap, (void *)v4_ebp_movesp_neg, (void *)v4_self_lea,
    (void *)v4_align2000, (void *)v4_and_m1, (void *)v4_mask_f3, (void *)v4_mask_f3_esp, (void *)v4_and_sp_neg,
    (void *)v4_mask_f3_frame, (void *)v4_unk_push_neg, (void *)v4_unk_call_neg, (void *)v4_restore_push,
    (void *)v4_restore_call, (void *)v4_restore_call_neg, (void *)v4_bounded_call, (void *)v4_bounded_call_neg,
    (void *)v4_entry_call_neg, (void *)v4_entry_call_ebp_neg, (void *)v4_lea_p4, (void *)v4_lea_m20,
    (void *)v4_lea_m20_neg, (void *)v4_lea_ebp, (void *)v4_lea_ebp_d, (void *)v4_lea_idx_neg, (void *)v4_lea_base_neg,
    (void *)v4_lea_r_esp, (void *)v4_shrink, (void *)v4_shrink_neg, (void *)v4_post_ret0, (void *)v4_post_retN,
    (void *)v4_post_ret0_neg, (void *)v4_d8_local, (void *)v4_d8_arg, (void *)v4_d8_temp, (void *)v4_d8_down,
    (void *)v4_d8_bkeep, (void *)v4_d8_bdrop, (void *)v4_d9_1, (void *)v4_d9_2, (void *)v4_d9_3, (void *)v4_d9_4,
    (void *)v4_d9_5, (void *)v4_d9_6, (void *)v4_d9_7, (void *)v4_unk_push_load, (void *)v4_unk_push_pop,
    (void *)v4_unk_movebp, (void *)v4_tok_restore, (void *)v4_tok_ebp_neg, (void *)v4_tok_copy_neg,
    (void *)v4_tok_before_align, (void *)v4_tok_bounded_neg, (void *)v4_frame_bounded_neg,
    (void *)v4_push16, (void *)v4_push16_add2, (void *)v4_push16_neg,
    (void *)v4_segpush, (void *)v4_segpush16, (void *)v4_segpop, (void *)v4_segpush_frame,
    (void *)v4_g_hang, (void *)v4_tail_noreturn};

int main(int argc, char **argv) {
    int v[8] = {1, 2, 3, 4, 5, 6, 7, 8};
    int r = pos_calls(argc) + pos_loop(v, 8) + pos_frame(argc);
    // reference every negative control so the linker keeps it (never called: their behavior is deliberately broken)
    void *keep[] = {(void *)neg_esi_all, (void *)neg_edi_onepath, (void *)neg_swap, (void *)neg_cleanup,
                    (void *)neg_unbalanced, (void *)neg_tail, (void *)neg_ebx_frame, (void *)neg_ebp_leave,
                    (void *)neg_indirect, (void *)neg_calls_clobber, (void *)neg_escape, (void *)npos_save_restore,
                    (void *)npos_leave, (void *)npos_tail};
    if (argc > 99) printf("%p\n", keep[argc & 15]);
    if (argc > 98) printf("%p\n", keep_v4[argc % (sizeof keep_v4 / sizeof keep_v4[0])]);
    printf("%d\n", r);
    return 0;
}
