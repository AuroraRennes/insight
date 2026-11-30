// The blocks of good.s with binary annotations: each form's words, where each form starts in
// .hbngforms, and the sends in the block table only.
	.text
	.globl	_start
_start:
HBNG_load:
	adrp	x16, __hbng_chan
	str	x0, [x16]
	ldr	x0, [x0]
	ret
HBNG_cas_n_2:
	stlxp	w9, x8, x1, [x0]
	stp	x0, x0, [x16]
	cbnz	w9, HBNG_cas_n_2
HBNG_frame:
	stp	x29, x30, [sp, #-16]!
	mov	x29, sp
	ldp	x29, x30, [sp], #16
	adrp	x9, __hbng_chan
	str	x29, [x9]
	ret

	.bss
	.p2align 12
	.globl	__hbng_chan
__hbng_chan:
	.zero	4096

	.section .hbngannot,"a",@progbits
	.p2align 2
HBNG_load_annot:
	.word	0x107df000	// X16 <- Z
	.word	0x20006000	// X0 <- M[S0 .. +8]
HBNG_cas_n_2_annot:
	.word	0x48406000	// M[S0 .. +8] <- M[S0 .. +8] | X8: the store may fail
	.word	0x41406008	// M[S0 + 8 .. +8] <- M[S0 + 8 .. +8] | X1
	.word	0x097df000	// X9 <- Z
HBNG_frame_annot:
	.word	0x5d3d7ff0	// M[<SP> - 16 .. +8] <- X29
	.word	0x5e3d7ff8	// M[<SP> - 8 .. +8] <- X30
	.word	0x603d1ff0	// <SP> <- <SP> - 16
	.word	0x1d7ff000	// X29 <- the SP register's tag
	.word	0x683d0000	// <FP> <- <SP>
	.word	0x3d3d6000	// X29 <- M[<SP> .. +8]
	.word	0x3e3d6008	// X30 <- M[<SP> + 8 .. +8]
	.word	0x603d0010	// <SP> <- <SP> + 16
	.word	0x097df000	// X9 <- Z
	.word	0x68000000	// <FP> <- S0

	.section .hbngbbt,"a",@progbits
	.p2align 2
// Each entry: the block, its first word, its instructions (0x8000: the last one is a waypoint),
// its sends, its word count, then the instruction of each send.
	.word	HBNG_frame, HBNG_frame_annot
	.hword	0x8006, 1, 10, 4
	.p2align 2
	.word	HBNG_load, HBNG_load_annot
	.hword	0x8004, 1, 2, 1
	.p2align 2
	.word	HBNG_cas_n_2, HBNG_cas_n_2_annot
	.hword	0x8003, 2, 3, 1, 1
	.p2align 2

// Per block: its address, its number of forms, then each form's first instruction and first word.
	.section .hbngforms,"",@progbits
	.p2align 2
	.word	HBNG_load
	.hword	4, 0, 0, 1, 1, 2, 1, 3, 2
	.p2align 2
	.word	HBNG_cas_n_2
	.hword	3, 0, 0, 1, 3, 2, 3
	.p2align 2
	.word	HBNG_frame
	.hword	6, 0, 0, 1, 3, 2, 5, 3, 8, 4, 9, 5, 10
	.p2align 2

	.section .hbngfmt,"",@progbits
	.byte	1	// binary annotations
