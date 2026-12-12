entry:
addi x29, x2, 0
addi x28, x2, 33
addi x3, x2, 100
lui x26, 0xe00
addi x26, x26, 256
lui x6, 0x1000
addi x21, x0, 0
book_init:
lhu x20, 0(x3)
lhu x18, 2(x3)
lhu x12, 4(x3)
lhu x7, 6(x3)
lbu x14, 8(x3)
lhu x8, 10(x3)
add x18, x18, x3
addi x18, x18, 12
lui x19, 0xe00
add x19, x19, x8
addi x3, x3, 12
addi x30, x12, 2
mul x7, x7, x30
add x11, x26, x7
addi x31, x26, 0
zero_models:
sh x0, 0(x31)
addi x31, x31, 2
bltu x31, x11, zero_models
slli x15, x12, 1
add x15, x11, x15
addi x31, x11, 0
addi x8, x0, 1
fill_globals:
sh x8, 0(x31)
addi x31, x31, 2
bltu x31, x15, fill_globals
addi x27, x12, 0
addi x3, x3, 1
addi x5, x0, 0
addi x7, x0, 4
read_initial:
lbu x8, 0(x3)
addi x3, x3, 1
slli x5, x5, 8
or x5, x5, x8
addi x7, x7, -1
bne x7, x0, read_initial
addi x4, x0, 1
slli x4, x4, 32
addi x4, x4, -1
lui x22, 0xe02
addi x22, x22, 1024
addi x23, x0, 33
addi x24, x0, 0
addi x7, x0, 1
bne x21, x7, select
addi x24, x0, 3
select:
beq x21, x0, opcode_context
addi x7, x0, 1
beq x21, x7, register_context
immediate_context:
bne x24, x0, immediate_have_opcode
immediate_next_opcode:
lbu x23, 0(x22)
addi x22, x22, 1
add x7, x28, x23
lbu x25, 0(x7)
andi x7, x25, 8
beq x7, x0, immediate_next_opcode
immediate_have_opcode:
add x7, x29, x23
lbu x10, 0(x7)
add x10, x10, x24
jal x0, context_ready
register_context:
addi x7, x0, 3
bne x24, x7, register_test
lbu x23, 0(x22)
addi x22, x22, 1
add x7, x28, x23
lbu x25, 0(x7)
addi x24, x0, 0
register_test:
addi x7, x0, 1
sll x7, x7, x24
and x7, x7, x25
bne x7, x0, register_chosen
addi x24, x24, 1
jal x0, register_context
register_chosen:
slli x10, x23, 1
add x10, x10, x23
add x10, x10, x24
jal x0, context_ready
opcode_context:
addi x10, x23, 0
context_ready:
mul x10, x10, x30
add x10, x26, x10
jal x1, decode_symbol
sb x16, 0(x19)
addi x19, x19, 1
addi x20, x20, -1
beq x20, x0, book_done
beq x21, x0, opcode_update
addi x7, x0, 1
beq x21, x7, register_update
addi x24, x24, 1
sltiu x7, x16, 128
beq x7, x0, select
addi x24, x0, 0
jal x0, select
register_update:
addi x24, x24, 1
jal x0, select
opcode_update:
addi x23, x16, 0
jal x0, select
book_done:
addi x21, x21, 1
addi x3, x18, 0
addi x7, x0, 3
bltu x21, x7, book_init
addi x22, x28, 0
jal x0, normalizer_handoff
decode_symbol:
add x15, x10, x12
lhu x9, 0(x15)
addi x13, x0, 1
sll x13, x13, x14
add x9, x9, x13
mul x9, x9, x27
divu x7, x4, x9
divu x8, x5, x7
addi x16, x0, 0
addi x13, x0, 0
scan_frequency:
add x17, x10, x16
lbu x9, 0(x17)
mul x9, x9, x27
slli x17, x16, 1
add x17, x11, x17
lhu x17, 0(x17)
sll x17, x17, x14
add x9, x9, x17
add x17, x13, x9
bltu x8, x17, symbol_found
addi x13, x17, 0
addi x16, x16, 1
jal x0, scan_frequency
symbol_found:
mul x13, x13, x7
sub x5, x5, x13
mul x4, x7, x9
add x17, x10, x16
lbu x8, 0(x17)
addi x8, x8, 1
sb x8, 0(x17)
slli x17, x16, 1
add x17, x11, x17
lhu x8, 0(x17)
addi x8, x8, 1
sh x8, 0(x17)
lhu x8, 0(x15)
addi x8, x8, 1
sh x8, 0(x15)
addi x27, x27, 1
bgeu x4, x6, symbol_return
renormalize:
slli x4, x4, 8
lbu x8, 0(x3)
addi x3, x3, 1
slli x5, x5, 8
or x5, x5, x8
bltu x4, x6, renormalize
symbol_return:
jalr x0, x1, 0
normalizer_handoff:
