// A replay fixture: a syscall a signal interrupts, restarted once the handler returns.
// main creates a pipe, installs a SIGALRM handler with SA_RESTART, sets a 50 ms timer and reads
// the empty pipe; the handler writes a byte into it, then the kernel runs the read's svc again,
// which returns that byte.
	.text
	.globl	_start
_start:
	mov	x16, sp
	adrp	x17, __hbng_chan
	stp	x29, x16, [x17]
	b	main
.Lstart_end:
main:
	adrp	x0, fds
	add	x0, x0, :lo12:fds
	mov	x1, #0
	mov	x8, #59		// pipe2
	svc	#0
	adrp	x1, act
	add	x1, x1, :lo12:act
	mov	x0, #14		// SIGALRM
	mov	x2, #0
	mov	x3, #8
	mov	x8, #134	// rt_sigaction
	svc	#0
	mov	x0, #0		// ITIMER_REAL
	adrp	x1, timer
	add	x1, x1, :lo12:timer
	mov	x2, #0
	mov	x8, #103	// setitimer
	svc	#0
	adrp	x9, __hbng_chan
	adrp	x1, fds
	add	x1, x1, :lo12:fds
	str	x1, [x9]
	ldr	w0, [x1]
	adrp	x1, buf
	add	x1, x1, :lo12:buf
	mov	x2, #1
	mov	x8, #63		// read: blocks until the handler writes
	svc	#0
	mov	x0, #0
	mov	x8, #94		// exit_group
	svc	#0
	udf	#0	// exit_group does not return
handler:
	adrp	x9, __hbng_chan
	adrp	x1, fds
	add	x1, x1, :lo12:fds
	str	x1, [x9]
	ldr	w0, [x1, #4]
	adrp	x1, buf
	add	x1, x1, :lo12:buf
	mov	x2, #1
	mov	x8, #64		// write
	svc	#0
	ret
restorer:
	mov	x8, #139
	svc	#0
.Lrestorer_end:

	.data
	.p2align 3
act:	// the kernel's struct sigaction: SA_RESTART | SA_RESTORER
	.quad	handler, 0x14000000, restorer, 0
timer:	// struct itimerval: no interval, 50 ms
	.quad	0, 0, 0, 50000
fds:
	.word	0, 0
buf:
	.quad	0

	// The channel page, linked at a fixed address (build.sh: chan)
	.section .hbngchan,"aw",@nobits
	.globl	__hbng_chan
__hbng_chan:
	.zero	0x10000

	.section .hbngannot,"a",@progbits
HBNG_main_annot:
	.ascii	"@0\n" "X0 <- 0\n"
	.ascii	"@4\n" "X0 <- X0\n"
	.ascii	"@8\n" "X1 <- 0\n"
	.ascii	"@12\n" "X8 <- 0\n"
	.ascii	"@16\n" "svc\n"
	.ascii	"@20\n" "X1 <- 0\n"
	.ascii	"@24\n" "X1 <- X1\n"
	.ascii	"@28\n" "X0 <- 0\n"
	.ascii	"@32\n" "X2 <- 0\n"
	.ascii	"@36\n" "X3 <- 0\n"
	.ascii	"@40\n" "X8 <- 0\n"
	.ascii	"@44\n" "svc\n"
	.ascii	"@48\n" "X0 <- 0\n"
	.ascii	"@52\n" "X1 <- 0\n"
	.ascii	"@56\n" "X1 <- X1\n"
	.ascii	"@60\n" "X2 <- 0\n"
	.ascii	"@64\n" "X8 <- 0\n"
	.ascii	"@68\n" "svc\n"
	.ascii	"@72\n" "X9 <- 0\n"
	.ascii	"@76\n" "X1 <- 0\n"
	.ascii	"@80\n" "X1 <- X1\n"
	.ascii	"@84\n" "send X1\n"
	.ascii	"@88\n" "X0 <- M[<X1> .. +4]\n"
	.ascii	"@92\n" "X1 <- 0\n"
	.ascii	"@96\n" "X1 <- X1\n"
	.ascii	"@100\n" "X2 <- 0\n"
	.ascii	"@104\n" "X8 <- 0\n"
	.ascii	"@108\n" "svc\n"
	.ascii	"@112\n" "X0 <- 0\n"
	.ascii	"@116\n" "X8 <- 0\n"
	.ascii	"@120\n" "svc\n"
	.ascii	"END\n"
HBNG_handler_annot:
	.ascii	"@0\n" "X9 <- 0\n"
	.ascii	"@4\n" "X1 <- 0\n"
	.ascii	"@8\n" "X1 <- X1\n"
	.ascii	"@12\n" "send X1\n"
	.ascii	"@16\n" "X0 <- M[<X1> + 4 .. +4]\n"
	.ascii	"@20\n" "X1 <- 0\n"
	.ascii	"@24\n" "X1 <- X1\n"
	.ascii	"@28\n" "X2 <- 0\n"
	.ascii	"@32\n" "X8 <- 0\n"
	.ascii	"@36\n" "svc\n"
	.ascii	"@40\n"
	.ascii	"END\n"

	// Per block: its address and annotations, its instructions (0x8000: the last one is a branch,
	// call, return or isb), its sends, its words (0: text) and the index of each send's instruction
	.section .hbngbbt,"a",@progbits
	.word	main, HBNG_main_annot
	.hword	31, 1, 0, 21
	.p2align 2
	.word	handler, HBNG_handler_annot
	.hword	0x8000 + 11, 1, 0, 3
	.p2align 2

	// Code with no entry: the start code and the signal restorer
	.section .hbngskip,"",@progbits
	.word	_start, .Lstart_end
	.word	restorer, .Lrestorer_end

	.section .hbngfmt,"",@progbits
	.byte	0	// text annotations
