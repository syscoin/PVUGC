entry:
addi x3, x2, 0
lui x11, 0x800
lui x12, 0xe02
addi x14, x12, 0
addi x13, x0, 3
book_init:
lhu x4, 0(x3)
lbu x5, 2(x3)
lbu x6, 3(x3)
addi x7, x3, 4
add x8, x7, x5
lwu x9, 0(x8)
addi x8, x8, 4
addi x10, x0, 1
sll x10, x10, x6
addi x10, x10, -1
symbol:
and x16, x9, x10
addi x15, x0, 0
scan_frequency:
srli x17, x15, 1
add x17, x7, x17
lbu x18, 0(x17)
andi x20, x15, 1
slli x20, x20, 2
srl x18, x18, x20
andi x18, x18, 15
beq x18, x0, next_symbol
sub x20, x6, x18
addi x19, x0, 1
sll x19, x19, x20
bltu x16, x19, symbol_found
sub x16, x16, x19
next_symbol:
addi x15, x15, 1
jal x0, scan_frequency
symbol_found:
srl x9, x9, x6
mul x9, x9, x19
add x9, x9, x16
renormalize:
bgeu x9, x11, emit
lbu x20, 0(x8)
addi x8, x8, 1
slli x9, x9, 8
or x9, x9, x20
jal x0, renormalize
emit:
sb x15, 0(x12)
addi x12, x12, 1
addi x4, x4, -1
bne x4, x0, symbol
book_done:
addi x3, x8, 3
andi x3, x3, -4
lui x20, 1
add x14, x14, x20
addi x12, x14, 0
addi x13, x13, -1
bne x13, x0, book_init
addi x22, x3, 0
normalizer_handoff:
