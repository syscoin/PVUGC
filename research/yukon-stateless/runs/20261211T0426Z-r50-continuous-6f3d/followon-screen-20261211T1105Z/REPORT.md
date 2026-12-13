# R50 follow-on semantic-stream screen

The 25 executed variants did **not** identify a material follow-on reduction.
This is a bounded negative result for these transforms, not an impossibility
claim about the interpreter or signature construction.

The exact frozen 914-word guest produces opcode/register/immediate streams of
914/1,861/881 bytes. The current canonical Huffman containers, including their
headers and codebooks, occupy 487/1,080/719 bytes. Each tested encoded stream was
decoded using the existing Python canonical decoder, and each predictor was
inverted against the original stream or immediate list.

The screen tested ten register predictors (global, role, opcode/role, preceding
operand, and last destination; XOR and signed modulo-32 differences), twelve
adaptive rank coders (opcode/register; numeric/frequency initial tables;
move-to-front/transpose/front swap), two immediate-difference coders, and one
three-column register representation.

The best register result saves 87 container bytes before runtime costs. Its
frequency-ordered initial table alone requires 32 bytes if stored. Numeric
move-to-front saves 85 bytes before initialization and decoder instructions.
The best opcode result saves four gross bytes but needs a 33-byte initial
table if stored. Neither immediate-difference representation improves the
current immediate container. Even the optimistic independent total is only
91 gross bytes before every new runtime, state initialization and padding
cost. These tested variants cannot alone overcome the 266-byte claim gap
between our A=19,300 and pending #814's A=19,034.

Do not start a new complete proof build for these variants. Continue the
already-running exact R50 qualification. A substantial next program-size
experiment must exploit a different structure, such as instruction tuples,
selective interpretation, or a lower-cost boot representation, with actual
native engine costs included before adoption.

This screen did not alter selected images or sources. It is not a native
execution result, a Lean proof, a security certificate, an upstream submission,
or evidence that pending #814 has been officially accepted.

Reproduce from the workspace root:

```sh
python3 yukon-r50/program-analysis/followon-screen-20261211T1105Z/register_predictors.py
```
