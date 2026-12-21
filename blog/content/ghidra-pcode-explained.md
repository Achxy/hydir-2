The x86-64 instruction `test %rsi, %rdi` computes a bitwise result, sets several flags, and supplies the condition that a later branch reads. A decompiler reduces the sequence to an expression such as `(a & b) != 0`. **P-code is the representation that Ghidra uses between the assembly view and the decompiler view.** P-code expresses the effects of an instruction as a sequence of simpler operations over registers, memory, constants, and temporary values.

This article describes how to read P-code. It covers varnodes, address spaces, widths, memory operations, branches, calls, and the distinction between raw P-code and high P-code. Listings from two x86-64 ELF fixtures show actual addresses and operations. The final sections describe why these details matter when another tool, including HydIR, consumes Ghidra's output.

The primary references are Ghidra's own [SLEIGH manual](https://ghidra.re/ghidra_docs/languages/html/sleigh.html), [P-code operation reference](https://ghidra.re/ghidra_docs/languages/html/pcodedescription.html), and [additional operation reference](https://ghidra.re/ghidra_docs/languages/html/additionalpcode.html). The manual defines the model. The operation pages resolve questions that a printed line of P-code leaves ambiguous.

## Purpose of P-code

Ghidra analyzes many instruction sets. The bytes of an x86-64 `TEST`, an ARM comparison, and a MIPS branch differ, but the analyses behind decompilation require the same facts in each case: the bytes of state that an instruction reads, the bytes that it writes, the value that reaches a comparison, and the possible destinations of control flow.

[SLEIGH](https://ghidra.re/ghidra_docs/languages/html/sleigh.html) is Ghidra's processor-description language. A processor specification describes instruction decoding, assembly display, and the translation of instructions into P-code. P-code is a register-transfer language with a comparatively small operation vocabulary. Its operations state, for example, "copy these bytes", "add two values of this width", "load from this address space", or "branch if this one-byte condition is nonzero". An architecture supplies its register layout and instruction translations. The analyses then operate on P-code and do not handle each machine opcode separately.

P-code is not portable assembly in the sense of a complete standalone program. It describes operations over state that must be supplied. A P-code emulator still requires memory bytes, register values, address-space definitions, and behavior for operations whose effects are external or deliberately abstracted. The section [Limits of the P-code model](#limits-of-the-p-code-model) describes these requirements.

<figure>
<div class="diagram">
<svg viewBox="0 0 780 500" role="img" aria-labelledby="pcode-flow-title pcode-flow-desc">
<title id="pcode-flow-title">Where raw and high P-code sit in Ghidra</title>
<desc id="pcode-flow-desc">Instruction bytes are decoded by a SLEIGH processor specification into assembly and raw P-code. The decompiler analyzes and transforms raw P-code into high P-code, then renders C-like text.</desc>
<defs><marker id="pcode-flow-arrow" markerWidth="7" markerHeight="7" refX="6" refY="3.5" orient="auto"><path d="M0 0 L7 3.5 L0 7" class="arrow"/></marker></defs>
<g class="nodes" stroke-width="1.2">
<rect x="135" y="20" width="510" height="64"/><rect x="135" y="116" width="510" height="64"/>
<rect x="135" y="212" width="510" height="64"/><rect x="135" y="308" width="510" height="64"/>
<rect x="135" y="404" width="510" height="64"/>
</g>
<g font-size="17" text-anchor="middle">
<text x="390" y="60">Machine instruction bytes</text>
<text x="390" y="156">SLEIGH decode and semantic translation</text>
<text x="390" y="252">Raw P-code: ordered instruction effects</text>
<text x="390" y="348">High P-code: analyzed values and control flow</text>
<text x="390" y="444">C-like decompiler output</text>
</g>
<g fill="none" class="edges" stroke-width="1.5" marker-end="url(#pcode-flow-arrow)">
<path d="M390 84 V113"/><path d="M390 180 V209"/><path d="M390 276 V305"/><path d="M390 372 V401"/>
</g>
</svg>
</div>
<figcaption>Raw P-code expresses instruction behavior. High P-code is a decompiler product that incorporates value and type analysis.</figcaption>
</figure>

The diagram separates two forms that are both commonly called "Ghidra P-code": the operations attached directly to instructions, and the later, optimized operations inside a decompiled function. The two forms are related, but they answer different questions.

## Address spaces, varnodes, and operations

Ghidra's model begins with the **address space**, a named, indexed collection of storage units. A typical language specification has `ram` for main memory and `register` for processor registers. The SLEIGH compiler also supplies a `unique` space for temporary values and a `const` space for literal operands. A processor can define more spaces. A space has an address size and, for some architectures, an addressable unit larger than one byte. These details come from the selected language, not from the spelling of the P-code opcode. [Ghidra's SLEIGH introduction](https://ghidra.re/ghidra_docs/languages/html/sleigh.html) describes this model.

A **varnode** is a region within a space, written `(space, offset, size)`. The size is in bytes. The following lines show one illustrative varnode in each space:

~~~text
(register, 0x38, 8)   eight bytes beginning at register offset 0x38
(unique,   0xd5700, 8) eight temporary bytes
(const,    0xff, 8)    the eight-byte literal value 255
(ram,      0x2013d6, 8) an eight-byte region of RAM
~~~

The `const` space is a special case. The offset of a `const` varnode supplies the **value** of the literal. `(const, 0xff, 8)` does not direct an emulator to read eight bytes from address `0xff`. Conversely, a `ram` varnode names storage at a RAM address. It does not denote the numeric value of that address. Confusion between an address and the bytes stored at that address is a common cause of misread P-code listings.

Varnodes are **typeless storage**. A varnode does not state "signed integer", "pointer", or "C struct". The operation that uses the bytes supplies the interpretation. `INT_LESS` compares unsigned values, and `INT_SLESS` compares signed values. Both can read the same two varnodes. Ghidra's [SLEIGH manual](https://ghidra.re/ghidra_docs/languages/html/sleigh.html) also allows varnodes to overlap. In a typical x86-64 Ghidra register layout, the eight-byte `RAX`, four-byte `EAX`, and one-byte `AL` views all begin at register offset zero. A write to the low byte changes one of the bytes seen through the wider view. If a machine instruction also clears the upper half of `RAX` when it writes `EAX`, its P-code must express that behavior. Overlap alone does not produce the clearing. The three names are views of the same storage, not three independent source variables.

<figure class="pcode-visual" id="pcode-register-map">
<figcaption><strong>Overlapping views of one register.</strong> The columns run from the most significant byte on the left to the least significant byte on the right. Each bar covers the bytes named by that register view. The bottom row shows the bytes of <code>RAX = 0x1122334455667788</code>.</figcaption>
<div class="register-ranges" tabindex="0" aria-label="Overlapping x86-64 register byte ranges">
<div class="register-track"><span class="register-track-label">offset</span><span>+7</span><span>+6</span><span>+5</span><span>+4</span><span>+3</span><span>+2</span><span>+1</span><span>+0</span></div>
<div class="register-track"><span class="register-track-label">RAX</span><span class="register-range range-rax">eight bytes</span></div>
<div class="register-track"><span class="register-track-label">EAX</span><span class="register-range range-eax">low four bytes</span></div>
<div class="register-track"><span class="register-track-label">AX</span><span class="register-range range-ax">low two</span></div>
<div class="register-track"><span class="register-track-label">AH</span><span class="register-range range-ah">+1</span></div>
<div class="register-track"><span class="register-track-label">AL</span><span class="register-range range-al">+0</span></div>
<div class="register-track register-byte-values"><span class="register-track-label">bytes</span><span>11</span><span>22</span><span>33</span><span>44</span><span>55</span><span>66</span><span>77</span><span>88</span></div>
</div>
</figure>

A write to `AH` changes byte `+1` and leaves `AL` at `+0` unchanged. A write to `EAX` differs. A write to a 32-bit x86-64 general-purpose register also clears the upper 32 bits of the register. The four low bytes and the four cleared bytes change for different reasons. The varnode overlap accounts for the low bytes. The instruction semantics account for the cleared bytes. AMD's [architecture manual, section 3.4.5](https://docs.amd.com/api/khub/documents/sfvvekC9mDflu6vd3R0NXA/content), specifies the extension rule for 32-bit results and the preserved high bits for 8- and 16-bit results.

A **P-code operation** has an opcode, zero or more input varnodes, and at most one output varnode. An operation reads and writes those values or changes control flow. The [`PcodeOp` API](https://ghidra.re/ghidra_docs/api/ghidra/program/model/pcode/PcodeOp.html) represents that shape directly. One machine instruction can generate many operations because its behavior can include intermediate calculations, flags, memory effects, and a transfer of control.

| Space | Meaning of a varnode in the space | Common error |
| --- | --- | --- |
| `const` | The offset encodes a literal value | Treating it as memory to dereference |
| `register` | Bytes in Ghidra's processor register layout | Assuming two overlapping register views are separate |
| `unique` | Temporary storage used while expressing semantics | Assuming a numeric unique offset is a process address |
| `ram` | Bytes in the named memory space | Treating its address as its contents |

In raw instruction translation, the `unique` space holds temporary values. A SLEIGH author can declare a local temporary, and the compiler allocates its storage in the `unique` space. [Spinsel's small processor-module walkthrough](https://spinsel.dev/2020/06/17/ghidra-brainfuck-processor-2.html) shows the mechanism in a small instruction set. A SLEIGH local becomes a unique-space varnode, and `COPY` and `INT_ADD` operations update it. The mechanism is easier to follow there than in an x86 flag translation.

### Formal definition of a varnode

Let a varnode be $v=(s,o,n)$ with space $s$, offset $o$, and size $n$ bytes. For an ordinary storage space, a read of $v$ takes bytes $o$ through $o+n-1$ from the state of that space. Two varnodes overlap when they name the same space and their byte ranges intersect:

$$ {#varnode-overlap}
\operatorname{overlap}(v_1,v_2)
\iff s_1=s_2\ \land\
\max(o_1,o_2)<\min(o_1+n_1,o_2+n_2).
$$

The formula shows why `RAX`, `EAX`, and `AL` cannot be modeled as unrelated variables. A partial write changes exactly the bytes selected by its output varnode, plus any other writes explicitly present in the translated instruction. Endianness determines how a multi-byte value is assembled from those bytes. For example, the four little-endian bytes `78 56 34 12` represent the integer `0x12345678`. The same bytes interpreted as big-endian represent `0x78563412`. The endianness of the space, not the spelling of `INT_ADD`, selects the encoding. [Ghidra's P-code reference](https://ghidra.re/ghidra_docs/languages/html/pcoderef.html) defines that relationship.

The `const` space has its own rule. Its offset is the literal, so `(const, 0xff, 1)` yields `0xff`. It does not read $M_{\mathrm{const}}[0xff]$. The same distinction applies to branch destinations, where a constant-space varnode has an instruction-local meaning.

### SLEIGH locals and unique varnodes

The following fragment is the semantic body of a hypothetical swap instruction:

~~~c
local tmp:4 = r1;
r1 = r2;
r2 = tmp;
~~~

The fragment follows the temporary-variable pattern in Ghidra's [SLEIGH constructor documentation](https://ghidra.re/ghidra_docs/languages/html/sleigh_constructors.html). It is a semantic fragment, not a complete processor specification. The temporary preserves the old value of `r1` before `r1` is overwritten. The following raw translation is illustrative and is not Ghidra output:

~~~text
unique[tmp:4] = COPY register[r1:4]
register[r1:4] = COPY register[r2:4]
register[r2:4] = COPY unique[tmp:4]
~~~

Without the first operation, the last `COPY` has no saved original value of `r1` to read. The `unique` space exists because the description of one machine instruction can require temporary values that are neither architectural registers nor process RAM. A unique-space varnode is translation-time temporary storage. It is not an address in the memory map of the executable.

## Operand widths

The byte sizes in P-code are part of the semantics. An `INT_ADD` with two four-byte inputs and a four-byte output computes modulo `2^32`. The corresponding eight-byte operation computes modulo `2^64`. Neither operation keeps a ninth byte or sets a processor flag. The [operation reference](https://ghidra.re/ghidra_docs/languages/html/pcodedescription.html) defines separate operations such as `INT_CARRY` and `INT_SCARRY` for unsigned carry and signed overflow.

The following listing is the instruction `ADD AL,SIL` of the function `tour_add8`. It is verbatim output of Ghidra 12.2 for the fixture `pcode-tour.elf`, which the section [Reproduction of the listings](#reproduction-of-the-listings) describes. Each operation occupies two lines. The first line is Ghidra's Listing format, in which `$U58300:1` is a one-byte `unique` varnode and `0:1` is a one-byte constant. The second line is the `(space, offset, size)` form, in which `---` marks an operation without an output varnode.

~~~text
0040118b: 40 00 f0  ADD AL,SIL
  #0   CF = INT_CARRY AL, SIL
       (register, 0x200, 1) INT_CARRY (register, 0x0, 1) , (register, 0x30, 1)
  #1   OF = INT_SCARRY AL, SIL
       (register, 0x20b, 1) INT_SCARRY (register, 0x0, 1) , (register, 0x30, 1)
  #2   AL = INT_ADD AL, SIL
       (register, 0x0, 1) INT_ADD (register, 0x0, 1) , (register, 0x30, 1)
  #3   SF = INT_SLESS AL, 0:1
       (register, 0x207, 1) INT_SLESS (register, 0x0, 1) , (const, 0x0, 1)
  #4   ZF = INT_EQUAL AL, 0:1
       (register, 0x206, 1) INT_EQUAL (register, 0x0, 1) , (const, 0x0, 1)
  #5   $U58300:1 = INT_AND AL, 0xff:1
       (unique, 0x58300, 1) INT_AND (register, 0x0, 1) , (const, 0xff, 1)
  #6   $U58400:1 = POPCOUNT $U58300:1
       (unique, 0x58400, 1) POPCOUNT (unique, 0x58300, 1)
  #7   $U58500:1 = INT_AND $U58400:1, 1:1
       (unique, 0x58500, 1) INT_AND (unique, 0x58400, 1) , (const, 0x1, 1)
  #8   PF = INT_EQUAL $U58500:1, 0:1
       (register, 0x202, 1) INT_EQUAL (unique, 0x58500, 1) , (const, 0x0, 1)
~~~

With `AL = 0xff` and `SIL = 0x01`, operation `#0` sets `CF` to 1 because the unsigned sum does not fit in one byte. Operation `#1` sets `OF` to 0 because the signed sum $-1+1=0$ fits in one byte. Both operations read `AL` before operation `#2` replaces it with the wrapped result `0x00`. Operations `#3` and `#4` set `SF` to 0 and `ZF` to 1. Operations `#5` through `#8` count the one bits of the result, find none, and set `PF` to 1. The carry is a separate one-byte value, not a ninth bit of the result. The only write to the storage of `RAX` is the one-byte output `(register, 0x0, 1)`, so the seven higher bytes of `RAX` keep their values.

The 32-bit instruction `ADD EAX,ESI` of `tour_add32` has four-byte operands and one additional operation:

~~~text
00401191: 01 f0  ADD EAX,ESI
  #0   CF = INT_CARRY EAX, ESI
       (register, 0x200, 1) INT_CARRY (register, 0x0, 4) , (register, 0x30, 4)
  #1   OF = INT_SCARRY EAX, ESI
       (register, 0x20b, 1) INT_SCARRY (register, 0x0, 4) , (register, 0x30, 4)
  #2   EAX = INT_ADD EAX, ESI
       (register, 0x0, 4) INT_ADD (register, 0x0, 4) , (register, 0x30, 4)
  #3   RAX = INT_ZEXT EAX
       (register, 0x0, 8) INT_ZEXT (register, 0x0, 4)
  #4   SF = INT_SLESS EAX, 0:4
       (register, 0x207, 1) INT_SLESS (register, 0x0, 4) , (const, 0x0, 4)
  #5   ZF = INT_EQUAL EAX, 0:4
       (register, 0x206, 1) INT_EQUAL (register, 0x0, 4) , (const, 0x0, 4)
  #6   $U58300:4 = INT_AND EAX, 0xff:4
       (unique, 0x58300, 4) INT_AND (register, 0x0, 4) , (const, 0xff, 4)
  #7   $U58400:1 = POPCOUNT $U58300:4
       (unique, 0x58400, 1) POPCOUNT (unique, 0x58300, 4)
  #8   $U58500:1 = INT_AND $U58400:1, 1:1
       (unique, 0x58500, 1) INT_AND (unique, 0x58400, 1) , (const, 0x1, 1)
  #9   PF = INT_EQUAL $U58500:1, 0:1
       (register, 0x202, 1) INT_EQUAL (unique, 0x58500, 1) , (const, 0x0, 1)
~~~

Operation `#3` is an explicit `INT_ZEXT` from the four-byte `(register, 0x0, 4)` to the eight-byte `(register, 0x0, 8)`. This operation is the source of the four cleared bytes in the `EAX` case of the [register figure](#pcode-register-map). The eight-bit instruction has no corresponding operation. `INT_ZEXT` fills the new high bits with zero, and `INT_SEXT` repeats the sign bit. Each extension is a semantic step of the translation.

The same rule applies to shifts and comparisons. `INT_RIGHT` is a logical right shift, and `INT_SRIGHT` is an arithmetic right shift. `INT_LESS` and `INT_SLESS` disagree whenever the sign bit changes the ordering. An analyzer that translates every right shift to the same host-language operator, or every comparison to a signed comparison, produces incorrect results that appear plausible. The width and the opcode determine the result. The name that an analyst assigns to a variable does not.

Floating-point operations form a separate family that includes `FLOAT_ADD`, `FLOAT_EQUAL`, conversions, and NaN tests. A type hint of `double` does not make an integer operation a floating-point operation. Raw P-code is defined at the operation level. Type recovery is a later, separate stage.

The following Python fragment is an executable model of the integer rules. Python integers do not overflow, so the mask is the step that gives each operation its width. Run the fragment with `python pcode_widths.py`:

~~~python
def mask(nbytes):
    return (1 << (8 * nbytes)) - 1

def int_add(a, b, nbytes):
    return (a + b) & mask(nbytes)

def signed(bits, nbytes):
    width = 8 * nbytes
    bits &= mask(nbytes)
    sign = 1 << (width - 1)
    return bits - (1 << width) if bits & sign else bits

def int_less(a, b, nbytes):
    return int((a & mask(nbytes)) < (b & mask(nbytes)))

def int_sless(a, b, nbytes):
    return int(signed(a, nbytes) < signed(b, nbytes))

assert int_add(0xff, 1, 1) == 0x00
assert int_add(0xff, 1, 2) == 0x0100
assert int_less(0xff, 1, 1) == 0
assert int_sless(0xff, 1, 1) == 1
~~~

The first assertion is the `INT_ADD` of the `ADD AL,SIL` case above. The final two assertions use identical input bits. Under unsigned comparison, `0xff` is $255$. Under signed eight-bit comparison, it is $-1$. The code is a model of these opcodes for explanation, not a complete emulator. It omits memory, float formats, exceptional cases, and the instruction sequencing of the architecture. **The bytes of a varnode do not carry a permanent signedness tag.** The operation determines how the bytes are read.

`SUBPIECE` and `PIECE` select and combine bytes without reference to a C type. `SUBPIECE` takes its second input as a **byte count** to discard from the least-significant end. `PIECE` concatenates two inputs, with the most-significant part first and the least-significant part second. The instruction `MUL RSI` of `tour_mul` applies `SUBPIECE` to a 16-byte product:

~~~text
00401197: 48 f7 e6  MUL RSI
  #0   $Ua5e00:16 = INT_ZEXT RAX
       (unique, 0xa5e00, 16) INT_ZEXT (register, 0x0, 8)
  #1   $Ua5f00:16 = INT_ZEXT RSI
       (unique, 0xa5f00, 16) INT_ZEXT (register, 0x30, 8)
  #2   $Ua6100:16 = INT_MULT $Ua5e00:16, $Ua5f00:16
       (unique, 0xa6100, 16) INT_MULT (unique, 0xa5e00, 16) , (unique, 0xa5f00, 16)
  #3   RDX = SUBPIECE $Ua6100:16, 8:4
       (register, 0x10, 8) SUBPIECE (unique, 0xa6100, 16) , (const, 0x8, 4)
  #4   RAX = SUBPIECE $Ua6100:16, 0:4
       (register, 0x0, 8) SUBPIECE (unique, 0xa6100, 16) , (const, 0x0, 4)
  #5   CF = INT_NOTEQUAL RDX, 0:8
       (register, 0x200, 1) INT_NOTEQUAL (register, 0x10, 8) , (const, 0x0, 8)
  #6   OF = COPY CF
       (register, 0x20b, 1) COPY (register, 0x200, 1)
~~~

Operations `#0` and `#1` zero-extend `RAX` and `RSI` to 16 bytes, and operation `#2` multiplies them. Operation `#3` discards the **eight least-significant bytes** of the product and writes the remaining eight bytes to `RDX`. Operation `#4` discards zero bytes, and its eight-byte output truncates the product to the low half in `RAX`. With `RAX = RSI = 0x100000000`, the product is $2^{64}$, so `RDX` becomes 1, `RAX` becomes 0, and operations `#5` and `#6` set `CF` and `OF` to 1.

The second input of `SUBPIECE` is not a count of bytes to keep, and it is not a position measured from the most-significant end. In operation `#4`, the second input is zero and the output is eight bytes wide. The size of the output varnode sets the width of the result. The distinction matters when a translation splits a wide value into parts, because a wrong byte slice changes the meaning of a later comparison or memory write. The [operation reference](https://ghidra.re/ghidra_docs/languages/html/pcodedescription.html) defines the operand order and width constraints. With `INT_ZEXT`, `INT_SEXT`, `SUBPIECE`, and `PIECE`, a language specification expresses register slices and multiword results without architecture-specific opcodes.

## Translation of one x86-64 `TEST` instruction

The following five-instruction function comes from a checked-in [x86-64 ELF fixture](https://github.com/Achxy/hydir-2/blob/34dbb5b11d71e43feb10e8e83e87f307b92012eb/tests/fixtures/hydir_prism_showcase.S):

~~~asm
hydir_stage_bit_gate:
    mov  $0, %rax
    test %rsi, %rdi
    je   .Lbit_gate_done
    mov  $1, %rax
.Lbit_gate_done:
    ret
~~~

The function returns `1` when `RDI & RSI` is nonzero and `0` otherwise. That C-level summary omits the flags. The [saved Ghidra snapshot](https://github.com/Achxy/hydir-2/blob/34dbb5b11d71e43feb10e8e83e87f307b92012eb/tests/fixtures/ghidra_prism_bit_gate_oracle_v2.json) records **five machine instructions and fifteen raw P-code operations**. The `TEST` at `0x2013d6` contributes nine of those operations.

The following listing is a transcription of the nine operations and of the branch that reads their result. It substitutes flag names for the one-byte register offsets of the fixture and short names for the unique-space offsets. The operation order and the calculations come from the saved raw export.

~~~text
0x2013d6  test %rsi, %rdi
    CF = COPY 0
    OF = COPY 0
    t0:8 = INT_AND RDI:8, RSI:8
    SF = INT_SLESS t0:8, 0:8
    ZF = INT_EQUAL t0:8, 0:8
    t1:8 = INT_AND t0:8, 0xff:8
    t2:1 = POPCOUNT t1:8
    t3:1 = INT_AND t2:1, 1:1
    PF = INT_EQUAL t3:1, 0:1

0x2013d9  je 0x2013e2
    CBRANCH 0x2013e2, ZF
~~~

`TEST` computes the AND but does not store the result in either input register. `t0` is temporary storage. The raw translation clears carry and overflow, derives the sign and zero flags, and calculates parity from the low byte. The next instruction reads `ZF`. A hand-written rule that treats `test` as a plain AND therefore omits observable state, even when the rule predicts the return value of this function.

The flag names in the transcription are editorial. The JSON contains varnodes such as `(register, 0x206, 1)` for the zero flag and `(unique, 0xd5700, 8)` for `t0`, together with the source instruction address and the sequence position of each operation. The offsets belong to the Ghidra language used for this binary. They are not universal register numbers. The `pcode-tour.elf` dump shows the same translation in Ghidra's own notation. The `TEST RSI,RSI` at `00401210` has the same nine opcodes in the same order, with `$Ud5700:8` in the position of `t0`.

With `RDI = 0x48` and `RSI = 0x08`, the AND is nonzero, so `ZF = 0` and `JE` falls through to the `mov $1`. With `RDI = 0x40`, the AND is zero, so `ZF = 1` and `JE` transfers control to `ret`. The operations make each step of the condition traceable:

~~~text
RDI and RSI  ->  INT_AND  ->  t0  ->  INT_EQUAL(t0, 0)  ->  ZF  ->  CBRANCH
~~~

The chain also gives a procedure for reading unfamiliar P-code. Start at the branch condition. Find the operation that writes the condition varnode. Follow the inputs backward to registers, constants, or memory. Then summarize the condition as a C-like expression.

The following table lists every flag that the nine operations set for three inputs. The parity flag records whether the **low byte** has an even number of set bits. Zero has zero set bits, so its parity is even.

| RDI | RSI | `t0 = RDI & RSI` | SF | ZF | PF | `JE` |
| --- | --- | --- | --- | --- | --- | --- |
| `0x48` | `0x08` | `0x08` | 0 | 0 | 0 | Fall through |
| `0x40` | `0x08` | `0x00` | 0 | 1 | 1 | Take branch |
| `0x8000000000000000` | same | same | 1 | 0 | 1 | Fall through |

In all three rows, `CF = OF = 0`. In the third row, the sign bit is set and the low byte is zero, so `SF = 1` and `PF = 1` at the same time. Each flag records a different property of the same result. The following Python function implements the `TEST` flag behavior of the fixture:

~~~python
MASK64 = (1 << 64) - 1

def test_flags(rdi, rsi):
    result = (rdi & rsi) & MASK64
    low_byte = result & 0xff
    return {
        "result": result,
        "CF": 0,
        "OF": 0,
        "SF": (result >> 63) & 1,
        "ZF": int(result == 0),
        "PF": int(low_byte.bit_count() % 2 == 0),
    }

assert test_flags(0x48, 0x08)["ZF"] == 0
assert test_flags(0x40, 0x08)["ZF"] == 1
assert test_flags(1 << 63, 1 << 63)["SF"] == 1
~~~

The model is narrower than the execution of an ELF. It computes the raw `TEST` effect on supplied register values. It makes no claim about how a larger program obtains those values.

## Memory access with `LOAD` and `STORE`

The printed form of a `LOAD` can mislead. The first input names the **space being accessed**. The second input holds a **pointer offset**. The size of the output determines how many bytes are read. `STORE` has a destination space, a pointer offset, and a value whose size determines the write width. The [operation reference](https://ghidra.re/ghidra_docs/languages/html/pcodedescription.html) states this distinction explicitly.

The instruction `MOV EAX,dword ptr [RDI + RSI*0x4 + 0x10]` of `tour_load` is a scaled-index read:

~~~text
0040119b: 8b 44 b7 10  MOV EAX,dword ptr [RDI + RSI*0x4 + 0x10]
  #0   $U9d00:8 = INT_ADD 16:8, RDI
       (unique, 0x9d00, 8) INT_ADD (const, 0x10, 8) , (register, 0x38, 8)
  #1   $U9e00:8 = INT_MULT RSI, 4:8
       (unique, 0x9e00, 8) INT_MULT (register, 0x30, 8) , (const, 0x4, 8)
  #2   $Ua000:8 = INT_ADD $U9d00:8, $U9e00:8
       (unique, 0xa000, 8) INT_ADD (unique, 0x9d00, 8) , (unique, 0x9e00, 8)
  #3   $U23c00:4 = LOAD ram($Ua000:8)
       (unique, 0x23c00, 4) LOAD (const, 0x1b1, 4) , (unique, 0xa000, 8)
  #4   EAX = COPY $U23c00:4
       (register, 0x0, 4) COPY (unique, 0x23c00, 4)
  #5   RAX = INT_ZEXT EAX
       (register, 0x0, 8) INT_ZEXT (register, 0x0, 4)
~~~

Operations `#0` through `#2` compute the pointer `RDI + RSI*4 + 0x10` in the eight-byte varnode `(unique, 0xa000, 8)`. Operation `#3` is the `LOAD`. Its first input, `(const, 0x1b1, 4)`, is a space ID, not an arithmetic literal. The `== SPACES` table of the dump lists the four spaces of this language:

| Space | ID | Type | Address size in bytes | Unit size in bytes |
| --- | --- | --- | --- | --- |
| `const` | `0x30` | constant | 8 | 1 |
| `unique` | `0x123` | unique | 4 | 1 |
| `ram` | `0x1b1` | ram | 8 | 1 |
| `register` | `0x224` | register | 4 | 1 |

ID `0x1b1` selects `ram`, and the Listing form prints the operation as `LOAD ram($Ua000:8)`. The second input, `(unique, 0xa000, 8)`, is the pointer. Its **contents** are an offset into `ram`. The four-byte output sets the read width. The space that holds the pointer varnode is `unique`, and the space that the operation reads is `ram`. Operations `#4` and `#5` copy the loaded value to `EAX` and zero-extend it into `RAX`.

The instruction `MOV dword ptr [RDI + 0x8],ESI` of `tour_store` is the corresponding write:

~~~text
004011a0: 89 77 08  MOV dword ptr [RDI + 0x8],ESI
  #0   $U8e00:8 = INT_ADD RDI, 8:8
       (unique, 0x8e00, 8) INT_ADD (register, 0x38, 8) , (const, 0x8, 8)
  #1   $Ud300:4 = COPY ESI
       (unique, 0xd300, 4) COPY (register, 0x30, 4)
  #2   STORE ram($U8e00:8), $Ud300:4
        ---  STORE (const, 0x1b1, 4) , (unique, 0x8e00, 8) , (unique, 0xd300, 4)
~~~

The `STORE` has three inputs and no output. The inputs are the space ID `(const, 0x1b1, 4)`, the pointer `(unique, 0x8e00, 8)`, and the value `(unique, 0xd300, 4)`. The four-byte size of the value sets the write width.

Every space in the table has a unit size of one byte. In common x86-64 languages, an addressable RAM unit is one byte. Ghidra's definition also allows a space whose addressable unit is larger than one byte. For such a space, `LOAD` and `STORE` scale the pointer offset by the word size of the space to obtain a byte offset. An emulator that assumes every space is byte-addressed can read the wrong location and still produce a well-formed P-code trace.

The raw `RET` of the `TEST` fixture shows the two roles of `const` in adjacent operations. The following listing gives its three operations with the exact exported offsets. The address-space table of that fixture also maps ID `0x1b1` to `ram`.

~~~text
0x2013e2:
  (register,0x288,8) = LOAD (const,0x1b1,8), (register,0x20,8)
  (register,0x20,8)  = INT_ADD (register,0x20,8), (const,0x8,8)
  RETURN (register,0x288,8)
~~~

In the first line, `(register,0x20,8)` holds the stack pointer value. `(const,0x1b1,8)` is the **space ID operand** of `LOAD` and selects RAM. `(register,0x288,8)` receives the eight bytes loaded from that stack address. In the second line, `(const,0x8,8)` is an ordinary numeric eight, and the stack pointer advances. The final operation transfers control to the loaded value. Both lines use the `const` space. The opcode and the operand position determine whether the offset is a space selector or a literal arithmetic input.

<figure class="pcode-visual" id="pcode-load-figure">
<figcaption><strong>The two inputs of <code>LOAD</code>.</strong> The figure uses an illustrative seed with <code>RSP = 0x700000</code> and supplied little-endian stack bytes. It does not claim that these bytes occur in the fixture ELF.</figcaption>
<div class="load-inputs">
<div><span>Input 0 · space selector</span><code>(const, 0x1b1, 8)</code><strong>RAM</strong></div>
<div><span>Input 1 · pointer value</span><code>(register, 0x20, 8)</code><strong>0x700000</strong></div>
</div>
<p class="load-action"><code>LOAD</code> reads eight bytes from <code>ram[0x700000]</code> ↓</p>
<div class="load-byte-row" tabindex="0" aria-label="Eight consecutive stack bytes, lowest address first">
<div><span>+0</span><strong>ef</strong></div>
<div><span>+1</span><strong>be</strong></div>
<div><span>+2</span><strong>ad</strong></div>
<div><span>+3</span><strong>de</strong></div>
<div><span>+4</span><strong>00</strong></div>
<div><span>+5</span><strong>00</strong></div>
<div><span>+6</span><strong>00</strong></div>
<div><span>+7</span><strong>00</strong></div>
</div>
<p>The loaded value is <code>0x00000000deadbeef</code>. A separate mapping check is required before the value is treated as an executable return target.</p>
</figure>

When byte `+3` is unknown, the seven known bytes do not determine the eight-byte value, because the unknown byte occupies bits 24 through 31. A zero substituted for the unknown byte converts a missing observation into a fabricated return address. The `LOAD` operation defines the read. The initial state determines whether the read has a known result.

For a word-addressed space, the pointer conversion is:

$$ {#pcode-word-addressing}
\operatorname{byteOffset}=\operatorname{pointerOffset}\times\operatorname{wordsize}.
$$

If `wordsize = 2` and the pointer offset is `0x10`, `LOAD` starts at byte offset `0x20`. The scaling applies to a dereference through `LOAD` or `STORE`. It is not a rule for every P-code address. [Ghidra's reference manual](https://ghidra.re/ghidra_docs/languages/html/pcoderef.html) states that exception explicitly.

P-code alone does not determine **which bytes are present** in memory. A `LOAD` specifies the location and the width of a read. It does not establish that a file initializes those bytes, that a pointer is mapped, or that a previous call has a known effect. A decompiler can reason symbolically about the load. A concrete emulator requires an initial state or an explicit unknown result.

The following function is a minimal read for the little-endian RAM of the x86-64 fixture:

~~~python
def load_le(known_bytes, address, size):
    missing = [address + i for i in range(size)
               if address + i not in known_bytes]
    if missing:
        raise ValueError(f"unknown memory byte at {missing[0]:#x}")
    return sum(known_bytes[address + i] << (8 * i)
               for i in range(size))

stack = {
    0x700000 + i: byte
    for i, byte in enumerate((0xef, 0xbe, 0xad, 0xde, 0, 0, 0, 0))
}
assert load_le(stack, 0x700000, 8) == 0xdeadbeef
~~~

The check for missing bytes is the essential line. A replacement such as `known_bytes.get(address + i, 0)` converts unknown memory into a zero-filled stack without any report. An emulator then reports success on a state that no one supplied. A model of a real process also requires mapped segments, permissions, and writes. The example is sufficient to show that a P-code `LOAD` does not supply its own input.

## Branches, calls, and returns

`BRANCH` uses its destination varnode as an address descriptor, not as a value to read. `CBRANCH` adds a one-byte condition, and a nonzero condition takes the branch. A destination in the **constant** space has a special meaning. It is a relative jump among the P-code operations generated for the **current machine instruction**, not a jump to a constant machine address. Ghidra's [branch definitions](https://ghidra.re/ghidra_docs/languages/html/pcodedescription.html) specify this relative form. The instruction `BSF RAX,RDI` of `tour_bsf` uses it three times:

~~~text
004011a4: 48 0f bc c7  BSF RAX,RDI
  #0   $U64300:8 = COPY 0:8
       (unique, 0x64300, 8) COPY (const, 0x0, 8)
  #1   ZF = INT_EQUAL RDI, 0:8
       (register, 0x206, 1) INT_EQUAL (register, 0x38, 8) , (const, 0x0, 8)
  #2   $U64500:1 = INT_EQUAL ZF, 1:1
       (unique, 0x64500, 1) INT_EQUAL (register, 0x206, 1) , (const, 0x1, 1)
  #3   CBRANCH <0>, $U64500:1
        ---  CBRANCH (const, 0x7, 4) , (unique, 0x64500, 1)
  <1>
  #4   $U64600:8 = INT_RIGHT RDI, $U64300:8
       (unique, 0x64600, 8) INT_RIGHT (register, 0x38, 8) , (unique, 0x64300, 8)
  #5   $U64700:8 = INT_AND $U64600:8, 1:8
       (unique, 0x64700, 8) INT_AND (unique, 0x64600, 8) , (const, 0x1, 8)
  #6   $U64800:1 = INT_NOTEQUAL $U64700:8, 0:8
       (unique, 0x64800, 1) INT_NOTEQUAL (unique, 0x64700, 8) , (const, 0x0, 8)
  #7   CBRANCH <0>, $U64800:1
        ---  CBRANCH (const, 0x3, 4) , (unique, 0x64800, 1)
  #8   $U64300:8 = INT_ADD $U64300:8, 1:8
       (unique, 0x64300, 8) INT_ADD (unique, 0x64300, 8) , (const, 0x1, 8)
  #9   BRANCH <1>
        ---  BRANCH (const, 0xfffffffb, 4)
  <0>
  #10  RAX = COPY $U64300:8
       (register, 0x0, 8) COPY (unique, 0x64300, 8)
~~~

Operation `#3` is `CBRANCH (const, 0x7, 4)`. The offset 7 is relative to the operation itself, so a true condition selects operation `#10`, which the Listing form marks with the label `<0>`. Operation `#7` branches forward by 3 to the same label. Operation `#9` is `BRANCH (const, 0xfffffffb, 4)`. As a four-byte two's-complement value, `0xfffffffb` is $-5$, so the branch returns to operation `#4` at the label `<1>`. Operations `#4` through `#9` are a loop inside one machine instruction. Each iteration tests one bit of `RDI` and increments the counter in `(unique, 0x64300, 8)`. None of the three targets is a machine address.

A SLEIGH specification uses the relative form to describe a conditional choice or a loop inside one architectural instruction. The [constructor documentation](https://ghidra.re/ghidra_docs/languages/html/sleigh_constructors.html) shows labels and conditional jumps inside a semantic section. The compiler encodes those label jumps as P-code-relative indices. A tool that records only instruction-to-instruction edges does not represent this control flow.

Other instructions branch to `ram` addresses. `CMOVL RAX,RSI` of `tour_cmov` skips its final `COPY` with a branch to the next instruction:

~~~text
004011c0: 48 0f 4c c6  CMOVL RAX,RSI
  #0   $U25a00:1 = INT_NOTEQUAL OF, SF
       (unique, 0x25a00, 1) INT_NOTEQUAL (register, 0x20b, 1) , (register, 0x207, 1)
  #1   $U77200:8 = COPY RSI
       (unique, 0x77200, 8) COPY (register, 0x30, 8)
  #2   $U77300:1 = BOOL_NEGATE $U25a00:1
       (unique, 0x77300, 1) BOOL_NEGATE (unique, 0x25a00, 1)
  #3   CBRANCH *[ram]0x4011c4:8, $U77300:1
        ---  CBRANCH (ram, 0x4011c4, 8) , (unique, 0x77300, 1)
  #4   RAX = COPY $U77200:8
       (register, 0x0, 8) COPY (unique, 0x77200, 8)
~~~

The target `(ram, 0x4011c4, 8)` is the address of the `RET` that follows. `STOSB.REP` in `tour_rep_stos` uses `ram` targets in both directions. Its exit branch is `CBRANCH (ram, 0x4011b9, 8)`, and its repeat branch is `BRANCH (ram, 0x4011b7, 8)`, the address of the `STOSB.REP` instruction itself. A consumer of raw P-code must handle both target forms.

`BRANCHIND` obtains the target offset from a varnode at run time. Jump tables and computed dispatch use this form. The current address space supplies the target space. The indirect jump of `tour_switch` loads its target from a table:

~~~text
004011d4: ff 24 fd 58 01 40 00  JMP qword ptr [0x400158 + RDI*0x8]
    flows: 004011ed, 004011db, 004011e7, 004011e1
  #0   $U9500:8 = INT_MULT RDI, 8:8
       (unique, 0x9500, 8) INT_MULT (register, 0x38, 8) , (const, 0x8, 8)
  #1   $U9700:8 = INT_ADD 0x400158:8, $U9500:8
       (unique, 0x9700, 8) INT_ADD (const, 0x400158, 8) , (unique, 0x9500, 8)
  #2   $U23d00:8 = LOAD ram($U9700:8)
       (unique, 0x23d00, 8) LOAD (const, 0x1b1, 4) , (unique, 0x9700, 8)
  #3   BRANCHIND $U23d00:8
        ---  BRANCHIND (unique, 0x23d00, 8)
~~~

Operations `#0` through `#2` load an eight-byte table entry from the address `0x400158 + RDI*8`. The `BRANCHIND` names only the varnode `(unique, 0x23d00, 8)`. The four destinations in the `flows:` line are the result of `Instruction.getFlows()`, which reports Ghidra's analysis of the instruction. They are not part of the P-code operation. Without the run-time value or a sound finite target set, a program can have more destinations than a static listing shows.

The **raw** behavior of `CALL`, `CALLIND`, and `RETURN` is lower level than the names suggest. The reference describes raw `CALL` as a branch that is marked as call-like for analysis. It does not push a return address onto a hidden P-code call stack. Raw `RETURN` is likewise a return-like indirect branch. The other P-code operations of the machine instruction carry effects such as saving or loading a return address. The direct call of `tour_call` shows the order:

~~~text
004011c5: e8 c5 ff ff ff  CALL 0x0040118f
  #0   RSP = INT_SUB RSP, 8:8
       (register, 0x20, 8) INT_SUB (register, 0x20, 8) , (const, 0x8, 8)
  #1   STORE ram(RSP), 0x4011ca:8
        ---  STORE (const, 0x1b1, 8) , (register, 0x20, 8) , (const, 0x4011ca, 8)
  #2   CALL *[ram]0x40118f:8
        ---  CALL (ram, 0x40118f, 8)
~~~

Operation `#0` subtracts eight from `RSP`. Operation `#1` stores the return address `0x4011ca` at the new stack address. Operation `#2`, the `CALL`, follows both and names the target `(ram, 0x40118f, 8)`. The indirect call of `tour_callind` has the same two stack operations and passes a varnode to `CALLIND`:

~~~text
004011cb: ff d7  CALL RDI
    flows: (none)
  #0   $U75000:8 = COPY RDI
       (unique, 0x75000, 8) COPY (register, 0x38, 8)
  #1   RSP = INT_SUB RSP, 8:8
       (register, 0x20, 8) INT_SUB (register, 0x20, 8) , (const, 0x8, 8)
  #2   STORE ram(RSP), 0x4011cd:8
        ---  STORE (const, 0x1b1, 8) , (register, 0x20, 8) , (const, 0x4011cd, 8)
  #3   CALLIND $U75000:8
        ---  CALLIND (unique, 0x75000, 8)
~~~

Operation `#0` copies `RDI` to a `unique` varnode before the stack update, and `CALLIND` reads the copy. The `flows:` line is `(none)`, so Ghidra records no static destination for this call. `RET` is the reverse sequence. In both fixtures it is a `LOAD` from the stack, an `INT_ADD` that advances `RSP` by eight, and a `RETURN`. A reader who considers only the last operation of any of these instructions omits the stack effects.

These details affect emulation and lifting. A `CALL` operation can guide function recovery. Calling conventions, stack state, argument locations, and imported effects require additional information. The same limit applies to security analysis. One observed indirect-call target identifies the destination of one run. It does not identify every destination that the program can reach.

## Raw P-code and high P-code

**Raw P-code** is the result of instruction translation. It keeps the small operations that express the immediate effects of each instruction, including flags and temporary values. Ghidra exposes it through the [`Instruction.getPcode` API](https://ghidra.re/ghidra_docs/api/ghidra/program/model/listing/Instruction.html). A `PcodeOp` also carries a [sequence number](https://ghidra.re/ghidra_docs/api/ghidra/program/model/pcode/SequenceNumber.html) that records the source instruction address and the position of the operation among the operations of that instruction. The sequence number identifies the machine instruction behind each operation.

**High P-code** is the result of the decompiler's control-flow and data-flow analysis. Values can acquire SSA-style identity, variable names, and type information. The decompiler can simplify, rewrite, or remove operations that do not contribute to its chosen output. Ghidra exposes the resulting operations through a [`HighFunction`](https://ghidra.re/ghidra_docs/api/ghidra/program/model/pcode/HighFunction.html). The five-instruction `TEST` fixture has fifteen raw operations and four operations in its optional high P-code export. The difference is expected. The high form reduces the flag-and-branch sequence to a compact value expression and does not show every stack effect of the raw `ret` translation.

The `== COUNTS` table of the `pcode-tour.elf` dump shows the same reduction. The three rightmost columns are high P-code operation counts for each simplification style:

| Function | Instructions | Raw operations | `firstpass` | `normalize` | `decompile` |
| --- | --- | --- | --- | --- | --- |
| `tour_add8` | 3 | 14 | 26 | 3 | 3 |
| `tour_switch` | 13 | 37 | 38 | 16 | 11 |
| `tour_sum_weights` | 13 | 79 | 116 | 17 | 17 |
| `tour_pick` | 9 | 35 | 69 | 8 | 8 |
| `tour_bump` | 4 | 7 | 8 | 6 | 6 |

The `firstpass` counts exceed the raw counts in every row. The `firstpass` style is therefore not a copy of the raw listing.

Some opcodes appear only after analysis. Ghidra's [additional operations page](https://ghidra.re/ghidra_docs/languages/html/additionalpcode.html) lists them, including the following:

| High P-code operation | Meaning |
| --- | --- |
| `MULTIEQUAL` | An SSA phi. The output takes the input that corresponds to the predecessor through which control arrived |
| `INDIRECT` | A value may have changed through an effect that analysis cannot directly express, such as an alias |
| `PTRADD` | Pointer arithmetic recognized as an array index and element stride |
| `PTRSUB` | Pointer arithmetic recognized as an offset into a structure |
| `CAST` | The bits are copied, but their inferred type interpretation changes |

The C function `tour_pick` of the fixture merges two values:

~~~c
long tour_pick(long condition) {
    long x;
    if (condition)
        x = tour_first();
    else
        x = tour_second();
    return x + 1;
}
~~~

`tour_first` returns 4 and `tour_second` returns 9. Both are defined in the assembly file and are opaque to the compiler. Under the `decompile` style, the high P-code of `tour_pick` has eight operations in four basic blocks. Each line gives the instruction address and sequence time, the operation, and the high-variable names of the output and inputs:

~~~text
block 0 [00401240-00401244] in=[] out=[2,1]
  00401241:7  (register, 0x206, 1) INT_EQUAL (register, 0x38, 8) , (const, 0x0, 8) ; out=UNNAMED in0=condition
  00401244:12   ---  CBRANCH (ram, 0x40124d, 1) , (register, 0x206, 1) ; in1=UNNAMED
block 1 [0040124d-0040124d] in=[0] out=[3]
  0040124d:34  (register, 0x0, 8) CALL (ram, 0x401207, 8) ; out=lVar1
block 2 [00401246-0040124b] in=[0] out=[3]
  00401246:15  (register, 0x0, 8) CALL (ram, 0x401201, 8) ; out=lVar1
  0040124b:16   ---  BRANCH (ram, 0x401252, 1)
block 3 [00401252-00401256] in=[2,1] out=[]
  00401252:44  (register, 0x0, 8) MULTIEQUAL (register, 0x0, 8) , (register, 0x0, 8) ; out=lVar1 in0=lVar1 in1=lVar1
  00401252:18  (register, 0x0, 8) INT_ADD (register, 0x0, 8) , (const, 0x1, 8) ; out=UNNAMED in0=lVar1
  00401256:31   ---  RETURN (const, 0x0, 8) , (register, 0x0, 8) ; in1=UNNAMED
~~~

Block 3 has the two predecessors `in=[2,1]`, and its first operation is a two-input `MULTIEQUAL`. The output and both inputs are `(register, 0x0, 8)`, the storage of `RAX`, and all three belong to the high variable `lVar1`. One input is the value that the `CALL` in block 1 returns, and the other is the value that the `CALL` in block 2 returns. The operation selects the input that corresponds to the predecessor through which control arrived. It does **not** add the two values, select a value at random, or execute a machine instruction at the merge. In SSA notation, $x_3=\phi(x_1,x_2)$. Because the merge is an explicit operation, a backward slice from the `INT_ADD` reaches both calls. The raw listing of `tour_pick` has 35 operations and no merge operation. The printed high P-code of a compiled function depends on Ghidra's analysis and on the simplification style.

The two calls return 4 and 9, the values in the following figure. The figure is illustrative. It shows constant assignments in place of the two calls and omits the final `INT_ADD`.

<figure class="pcode-visual pcode-phi" id="pcode-phi-figure">
<figcaption><strong>Predecessor selection at a merge.</strong> The selected predecessor supplies the value of <code>x3</code>. The phi belongs to the analyzed data-flow graph. It is not a machine instruction.</figcaption>
<div class="diagram">
<svg viewBox="0 0 600 500" role="img" aria-labelledby="phi-title phi-desc">
<title id="phi-title">Two paths feed one MULTIEQUAL operation</title>
<desc id="phi-desc">A condition leads to a true block defining x1 as 4 or a false block defining x2 as 9. The selected predecessor flows into a merge block that defines x3 using MULTIEQUAL, then returns x3.</desc>
<defs><marker id="phi-arrow" markerWidth="8" markerHeight="8" refX="7" refY="4" orient="auto"><path d="M0 0 L8 4 L0 8 Z" class="phi-arrowhead"/></marker></defs>
<path class="phi-edge" d="M250 85 L150 175" marker-end="url(#phi-arrow)"/>
<path class="phi-edge" d="M350 85 L450 175" marker-end="url(#phi-arrow)"/>
<path class="phi-edge" d="M150 250 L240 335" marker-end="url(#phi-arrow)"/>
<path class="phi-edge" d="M450 250 L360 335" marker-end="url(#phi-arrow)"/>
<path class="phi-edge" d="M300 415 L300 450" marker-end="url(#phi-arrow)"/>
<g class="phi-node"><rect x="200" y="20" width="200" height="65"/><text x="300" y="60" text-anchor="middle">condition?</text></g>
<g class="phi-node"><rect x="55" y="180" width="190" height="70"/><text x="150" y="222" text-anchor="middle">x1 = 4</text></g>
<g class="phi-node"><rect x="355" y="180" width="190" height="70"/><text x="450" y="222" text-anchor="middle">x2 = 9</text></g>
<g class="phi-node"><rect x="180" y="340" width="240" height="75"/><text x="300" y="370" text-anchor="middle">x3 = MULTIEQUAL</text><text x="300" y="397" text-anchor="middle">(x1, x2)</text></g>
<text x="300" y="483" text-anchor="middle">return x3</text>
<text class="annotation" x="72" y="134">true edge</text>
<text class="annotation" x="438" y="134">false edge</text>
</svg>
</div>
</figure>

`PTRADD` and `PTRSUB` add a pointer interpretation to an addition. `PTRADD(base, i, size)` computes `base + i * size` and states that analysis treats `base` as a pointer to an array of `size`-byte elements. `PTRSUB(base, offset)` computes `base + offset` and states a proposed field offset inside a structured value. A decompiler can combine the two into `array[i].field`. [Ghidra's additional-opcode reference](https://ghidra.re/ghidra_docs/languages/html/additionalpcode.html) defines both calculations. The function `tour_sum_weights` sums the `weight` field of an array of `struct item { int id; int weight; long tag; }`. The following lines are the high P-code operations at the instruction addresses `00401215` and `00401226` under two styles. The other 15 operations of each style are omitted:

~~~text
== HIGH tour_sum_weights style=decompile (17 ops, 5 basic blocks)
  00401215:117  (register, 0x38, 8) PTRSUB (register, 0x38, 8) , (const, 0x4, 8) ; out=piVar2 in0=items
  00401226:118  (register, 0x38, 8) PTRADD (register, 0x38, 8) , (const, 0x4, 8) , (const, 0x4, 8) ; out=piVar2 in0=piVar2
== HIGH tour_sum_weights style=normalize (17 ops, 5 basic blocks)
  00401215:14  (register, 0x38, 8) INT_ADD (register, 0x38, 8) , (const, 0x4, 8)
  00401226:46  (register, 0x38, 8) INT_ADD (register, 0x38, 8) , (const, 0x10, 8)
~~~

Under `decompile`, the operation at `00401215` is a `PTRSUB` with offset 4, the offset of `weight` in the structure, and the decompiler prints `&items->weight`. The operation at `00401226` is a `PTRADD` with index 4 and element size 4. It advances the `int` pointer `piVar2` by $4\times 4=16$ bytes, the size of one `struct item`. Under `normalize`, which omits type recovery, the same positions hold plain `INT_ADD` operations with the constants `0x4` and `0x10`. The numeric results are equal. Only the `decompile` style states the pointer interpretation. The pointer operations explain the recovered C. The numeric offsets still require a check against the original accesses.

`INDIRECT` records a possible change that no operation in the function expresses directly. The function `tour_bump` writes 1 to the global `tour_counter`, writes 2 through the pointer `slot`, and returns `tour_counter`. The pointer can alias the global. The `decompile` style produces six operations:

~~~text
block 0 [00401260-00401279] in=[] out=[]
  00401260:0  (ram, 0x402280, 8) COPY (const, 0x1, 8) ; out=tour_counter
  0040126b:9  (ram, 0x402280, 8) INDIRECT (ram, 0x402280, 8) , (const, 0x2, 4) ; out=tour_counter in0=tour_counter
  0040126b:2   ---  STORE (const, 0x1b1, 4) , (register, 0x38, 8) , (const, 0x2, 8) ; in1=slot
  00401272:3  (register, 0x0, 8) COPY (ram, 0x402280, 8) ; out=UNNAMED in0=tour_counter
  00401279:8  (ram, 0x402280, 8) COPY (ram, 0x402280, 8) ; out=tour_counter in0=tour_counter
  00401279:6   ---  RETURN (const, 0x0, 8) , (register, 0x0, 8) ; in1=UNNAMED
~~~

The `INDIRECT` at `0040126b:9` has the instruction address of the `STORE`. Its output is a new version of `(ram, 0x402280, 8)` that the `STORE` may have changed. Its second input is `(const, 0x2, 4)`, and 2 is the sequence time of the `STORE`. The `COPY` at `00401272:3` reads the storage after the `INDIRECT`, so the decompiled function returns `tour_counter` and not the constant 1. The raw listing of `tour_bump` has no `INDIRECT`. It has the `STORE` and a later `COPY` from the same `ram` varnode.

The two forms serve different tasks. Raw P-code is the starting point for **emulation of exact instruction effects**. High P-code is suited to **tracing a value through a function** and to type-aware pattern matching. [A gentle introduction to static analysis with P-code](https://v0iddeck.com/articles/static-analysis-ghidra-pcode) uses high P-code for taint-style traversal. [twevs' high-P-code case study](https://twevs.github.io/2023/03/10/using-high-p-code-to-detect-patterns-in-decompiler-output.html) uses it to identify PlayStation graphics patterns that are difficult to recover from isolated machine instructions.

High P-code is not a single fixed result. Ghidra's [`DecompInterface.setSimplificationStyle` API](https://ghidra.re/ghidra_docs/api/ghidra/app/decompiler/DecompInterface.html) exposes styles such as `firstpass`, `normalize`, and `decompile`. `firstpass` gives a largely unmodified data-flow syntax tree, `normalize` omits type recovery and some final cleanup, and the default `decompile` performs the work aimed at C output. In the count table above, `tour_switch` has 16 operations under `normalize` and 11 under `decompile`. An analysis script that needs an early stack copy can obtain a different operation set from a script that requests the final C-oriented high P-code. Every recorded result should state the style. Two correct listings in different styles can otherwise appear to contradict each other.

The simplification has a cost. [NCC Group's Ghostrings investigation](https://www.nccgroup.com/research/earlyremoval-in-the-conservatory-with-the-wrench-exploring-ghidra-s-decompiler-internals-to-make-automatic-p-code-analysis-scripts/) found that a decompiler simplification stage could remove stack-copy operations that its Go-string recovery needed to inspect. [PracticalPCode](https://github.com/kohnakagawa/PracticalPCode) uses high-level data flow to recover dynamically resolved Win32 API names. In both cases, the result depends on the P-code stage that the script reads and on the transformations applied before the script receives the operations.

## Differences between P-code and LLVM IR

A lift from a binary to a compiler representation cannot map P-code opcodes to LLVM IR instructions by name. Both P-code and LLVM IR have operations named "add" and "load", but the surrounding contracts differ. Raw P-code can write overlapping architectural register bytes, uses named machine address spaces, and carries instruction-local control flow. LLVM IR gives computations SSA values and has its own pointer, memory, and undefined-behavior rules. A translation requires a model for those differences.

The result of an eight-bit P-code `INT_ADD` is the low eight bits of the sum. A corresponding LLVM fragment uses a plain `add i8`:

~~~llvm
%sum = add i8 %a, %b
%carry = icmp ult i8 %sum, %a
~~~

The second line computes the unsigned carry of the addition, the value that `INT_CARRY` writes to `CF` in the `ADD AL,SIL` listing. An LLVM lift must represent the carry because a later machine branch can read it. The LLVM `nsw` flag on the first line would assert that signed overflow cannot occur. If signed overflow occurs, LLVM produces a poison value. A P-code `INT_ADD` makes no such assertion. The [LLVM language reference](https://llvm.org/docs/LangRef.html) defines these flags and the poison behavior. A lift that adds `nsw` because the machine instruction resembles C arithmetic changes the program.

Pointers differ in the same way. High P-code `PTRADD` can encode an inferred array stride, and LLVM's `getelementptr` computes addresses under LLVM's pointer rules. Qualifiers such as `inbounds` add conditions whose violation can produce poison. The [LLVM GEP guide](https://llvm.org/docs/GetElementPtr.html) explains why such a qualifier is semantic and not decorative. Machine pointer arithmetic can wrap or target bytes that do not belong to a recovered C object. A lifter must justify each stronger LLVM claim or keep a more explicit machine-state representation.

For the same reason, **high P-code suits the study of recovered C** and **raw P-code suits the verification of instruction effects**. Each form removes a different amount of machine detail. Neither form converts an unfamiliar binary into a well-typed, exception-free LLVM program by opcode substitution.

## Inspection in Ghidra

Ghidra's Listing can display a P-code field. [Spinsel's walkthrough](https://spinsel.dev/2020/06/17/ghidra-brainfuck-processor-2.html) shows the field setup, including the **Display Raw Pcode** option. The Listing is suited to the inspection of single instructions. For repeatable inspection, save the following Ghidra Java script as `ExplainOneInstruction.java`, place the cursor on an instruction, and run the script:

~~~java
import ghidra.app.script.GhidraScript;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.pcode.PcodeOp;

public class ExplainOneInstruction extends GhidraScript {
    @Override
    protected void run() throws Exception {
        Instruction ins =
            currentProgram.getListing().getInstructionAt(currentAddress);
        if (ins == null) {
            println("Put the cursor on a decoded instruction.");
            return;
        }

        println(ins.getAddress() + "  " + ins.getMnemonicString());
        for (PcodeOp op : ins.getPcode(true)) {
            println("  #" + op.getSeqnum().getTime()
                    + "  " + op.getMnemonic()
                    + "  output=" + op.getOutput());
            for (int i = 0; i < op.getNumInputs(); i++) {
                println("      input[" + i + "]=" + op.getInput(i));
            }
        }
    }
}
~~~

The `true` argument requests the version that includes Ghidra's flow overrides, as documented by the [`Instruction` API](https://ghidra.re/ghidra_docs/api/ghidra/program/model/listing/Instruction.html). The script prints the opcode and each input separately because the operand position can change the meaning, as with the space ID of `LOAD`. `getSeqnum().getTime()` distinguishes operations at the same machine instruction address. An analyzer should read these structured fields. A parser of `op.toString()` output is fragile.

The analyzed form requires a different API. Save the following script as `ExplainHighPcode.java`, place the cursor inside a function, and run the script:

~~~java
import java.util.Iterator;
import ghidra.app.decompiler.DecompInterface;
import ghidra.app.decompiler.DecompileResults;
import ghidra.app.script.GhidraScript;
import ghidra.program.model.listing.Function;
import ghidra.program.model.pcode.HighFunction;
import ghidra.program.model.pcode.PcodeOpAST;
import ghidra.program.model.pcode.Varnode;

public class ExplainHighPcode extends GhidraScript {
    @Override
    protected void run() throws Exception {
        Function fn = currentProgram.getFunctionManager()
                                    .getFunctionContaining(currentAddress);
        if (fn == null) {
            println("Put the cursor inside a function.");
            return;
        }
        DecompInterface decompiler = new DecompInterface();
        try {
            decompiler.setSimplificationStyle("decompile");
            if (!decompiler.openProgram(currentProgram)) {
                println("Could not open the program in the decompiler.");
                return;
            }
            DecompileResults results =
                decompiler.decompileFunction(fn, 30, monitor);
            if (!results.decompileCompleted()) {
                println(results.getErrorMessage());
                return;
            }
            HighFunction high = results.getHighFunction();
            if (high == null) {
                println("Decompilation produced no HighFunction.");
                return;
            }
            Iterator<PcodeOpAST> ops = high.getPcodeOps();
            while (ops.hasNext()) {
                PcodeOpAST op = ops.next();
                println(op.getSeqnum().getTarget() + "  " + op);
                for (int i = 0; i < op.getNumInputs(); i++) {
                    Varnode input = op.getInput(i);
                    println("    input[" + i + "] " + input
                            + " <- " + input.getDef());
                }
            }
        } finally {
            decompiler.dispose();
        }
    }
}
~~~

The script prints high P-code in Ghidra's `decompile` style. The [`DecompInterface` API](https://ghidra.re/ghidra_docs/api/ghidra/app/decompiler/DecompInterface.html) documents how to open the program, check completion, and obtain the `HighFunction`. Each `input.getDef()` returns the high P-code operation that defines that input, when one is available. A constant or a live-in value can have no local definition. To compare operation sets, change the simplification style to `normalize` and run the script again. The definition and the uses of a high varnode are available through [`Varnode.getDef()` and `getDescendants()`](https://ghidra.re/ghidra_docs/api/ghidra/program/model/pcode/Varnode.html). The operation iterator is not an execution trace. Branches and `MULTIEQUAL` inputs still require control-flow context.

The recommended inspection order is as follows:

1. Locate the source instruction.
2. Read the raw operations and their widths.
3. Map the register varnodes through the selected language.
4. Follow the high P-code value chain when cross-block context is required.
5. Compare the resulting C-like expression with the original effects.

This order detects the errors that occur when an expression is accepted before its derivation is checked.

### Reproduction of the listings

The verbatim Ghidra listings in this article come from the fixture `pcode-tour.elf`. The site publishes the following files:

- [`pcode-tour.s`](/examples/pcode-tour.s) is the hand-written x86-64 assembly source.
- [`pcode-tour.c`](/examples/pcode-tour.c) is the C source of `tour_sum_weights`, `tour_pick`, and `tour_bump`.
- [`pcode-tour.elf`](/examples/pcode-tour.elf) is the linked ELF.
- [`DumpPcodeTour.java`](/examples/DumpPcodeTour.java) is the Ghidra headless script that writes the dump.
- [`pcode-tour.txt`](/examples/pcode-tour.txt) is the dump.

To build the ELF, run the following commands in the examples directory with `clang` and `ld.lld` from LLVM 22.1.0. `$TMP` is any scratch directory for the object files:

~~~sh
clang --target=x86_64-unknown-linux-gnu -c pcode-tour.s -o $TMP/tour-asm.o
clang --target=x86_64-unknown-linux-gnu -O1 -g -ffreestanding -fno-pic -fno-stack-protector -fno-asynchronous-unwind-tables -fdebug-compilation-dir=. -c pcode-tour.c -o $TMP/tour-c.o
ld.lld -static -nostdlib --build-id=none --image-base=0x400000 -e tour_entry -o pcode-tour.elf $TMP/tour-asm.o $TMP/tour-c.o
~~~

To write the dump, run Ghidra 12.2 in headless mode with default auto-analysis:

~~~sh
analyzeHeadless <project dir> PcodeTour -import <examples dir>/pcode-tour.elf -scriptPath <examples dir> -postScript DumpPcodeTour.java <examples dir>/pcode-tour.txt -deleteProject
~~~

The header of the dump records the same commands, the Ghidra version, the language ID `x86:LE:64:default`, and the SHA-256 of the ELF.

## Limits of the P-code model

P-code has a defined vocabulary, but it represents some effects as placeholders. `CALLOTHER` identifies a language-defined user operation. The name and the inputs of the operation do not specify every side effect. Ghidra's [pseudo-operation reference](https://ghidra.re/ghidra_docs/languages/html/pseudo-ops.html) states that such an operation can require architecture-specific handling or conservative treatment as a black box. The limit applies to unusual instructions, hardware interactions, and virtualized or obfuscated code. The `SYSCALL` instruction of `tour_syscall` is an example:

~~~text
004011fe: 0f 05  SYSCALL
  #0   RCX = COPY 0x401200:8
       (register, 0x8, 8) COPY (const, 0x401200, 8)
  #1   R11 = COPY rflags
       (register, 0x98, 8) COPY (register, 0x280, 8)
  #2   CALLOTHER "syscall"
        ---  CALLOTHER (const, 0x5, 4)
~~~

Operations `#0` and `#1` copy the address of the next instruction to `RCX` and `rflags` to `R11`. The system call is the single operation `CALLOTHER "syscall"`. Its only input, `(const, 0x5, 4)`, identifies the user operation that the Listing form prints by name. The P-code states nothing about the kernel service or about the registers and memory that the service changes.

`CMPXCHG.LOCK qword ptr [RDI],RDX` of `tour_cmpxchg` begins and ends with two further user operations:

~~~text
004011ac: f0 48 0f b1 17  CMPXCHG.LOCK qword ptr [RDI],RDX
  #0   CALLOTHER "LOCK"
        ---  CALLOTHER (const, 0x11, 4)
  #1   $Ud400:8 = LOAD ram(RDI)
       (unique, 0xd400, 8) LOAD (const, 0x1b1, 4) , (register, 0x38, 8)
  #2   $U19ae00:8 = COPY $Ud400:8
       (unique, 0x19ae00, 8) COPY (unique, 0xd400, 8)
  #3   CF = INT_LESS RAX, $U19ae00:8
       (register, 0x200, 1) INT_LESS (register, 0x0, 8) , (unique, 0x19ae00, 8)
  #4   OF = INT_SBORROW RAX, $U19ae00:8
       (register, 0x20b, 1) INT_SBORROW (register, 0x0, 8) , (unique, 0x19ae00, 8)
  #5   $U19b000:8 = INT_SUB RAX, $U19ae00:8
       (unique, 0x19b000, 8) INT_SUB (register, 0x0, 8) , (unique, 0x19ae00, 8)
  #6   SF = INT_SLESS $U19b000:8, 0:8
       (register, 0x207, 1) INT_SLESS (unique, 0x19b000, 8) , (const, 0x0, 8)
  #7   ZF = INT_EQUAL $U19b000:8, 0:8
       (register, 0x206, 1) INT_EQUAL (unique, 0x19b000, 8) , (const, 0x0, 8)
  #8   $U58300:8 = INT_AND $U19b000:8, 0xff:8
       (unique, 0x58300, 8) INT_AND (unique, 0x19b000, 8) , (const, 0xff, 8)
  #9   $U58400:1 = POPCOUNT $U58300:8
       (unique, 0x58400, 1) POPCOUNT (unique, 0x58300, 8)
  #10  $U58500:1 = INT_AND $U58400:1, 1:1
       (unique, 0x58500, 1) INT_AND (unique, 0x58400, 1) , (const, 0x1, 1)
  #11  PF = INT_EQUAL $U58500:1, 0:1
       (register, 0x202, 1) INT_EQUAL (unique, 0x58500, 1) , (const, 0x0, 1)
  #12  CBRANCH <0>, ZF
        ---  CBRANCH (const, 0x3, 4) , (register, 0x206, 1)
  #13  RAX = COPY $U19ae00:8
       (register, 0x0, 8) COPY (unique, 0x19ae00, 8)
  #14  BRANCH <1>
        ---  BRANCH (const, 0x3, 4)
  <0>
  #15  $Ud400:8 = COPY RDX
       (unique, 0xd400, 8) COPY (register, 0x10, 8)
  #16  STORE ram(RDI), $Ud400:8
        ---  STORE (const, 0x1b1, 4) , (register, 0x38, 8) , (unique, 0xd400, 8)
  <1>
  #17  CALLOTHER "UNLOCK"
        ---  CALLOTHER (const, 0x12, 4)
~~~

Operations `#0` and `#17` are `CALLOTHER "LOCK"` and `CALLOTHER "UNLOCK"`. Their names correspond to the `LOCK` prefix of the instruction, and their only inputs are the identifiers `(const, 0x11, 4)` and `(const, 0x12, 4)`. The operations between them express the compare and the conditional `STORE` as an ordinary sequence with instruction-local branches. The P-code does not define what the two user operations do. A consumer must supply any model of atomicity.

Likewise, `INT_DIV` defines an unsigned quotient and leaves division-by-zero behavior to the surrounding model. The [operation reference](https://ghidra.re/ghidra_docs/languages/html/pcodedescription.html) does not define it as an automatic processor trap. A direct `CALL` operation does not state what an imported library routine changes. A `LOAD` does not populate missing memory. High P-code can introduce type and alias assumptions that make a function readable and remove an effect that a particular analysis needs to observe.

These limits are the subject of formal study. [Naus, Verbeek, Walker, and Ravindran's P-code semantics work](https://link.springer.com/chapter/10.1007/978-3-031-25803-9_7) examines **high** P-code and the information required to give it executable meaning. The scope of that work is high P-code. Findings about a decompiler-transformed representation do not transfer automatically to every raw operation. A claimed execution result should therefore name the P-code stage, the selected language, and the state assumptions.

John Toterhi's [Ghidra P-code emulation walkthrough](https://medium.com/@cetfor/emulating-ghidras-pcode-why-how-dd736d22dfb) demonstrates the state requirement. It sets up registers, memory, a starting address, and steps in Ghidra's emulator. An emulator determines what the operations do for one supplied state and one path. Static analysis addresses many possible states.

### Scope of a seeded experiment

When a run of the `TEST` fixture function is seeded with `RDI = 0x48` and `RSI = 0x08` at entry, the nine `TEST` operations determine the flags. The branch determines the next instruction. The later `RET` reads eight bytes from the address in `RSP`. Unless a caller or a test harness supplies those stack bytes, the return destination is unknown. The experiment is a transition system:

$$ {#pcode-state-step}
S_{i+1}=F_{\mathrm{op}_i}(S_i),\qquad
S_i=(R_i,M_i,\mathrm{pc}_i).
$$

Here $R$ is the register and temporary state, $M$ is memory, and $\mathrm{pc}$ identifies the current P-code operation or machine instruction. The function $F_{\mathrm{op}_i}$ is defined only for the inputs that the operation has. For the `RET`, those inputs include eight readable stack bytes. `ZF` is computable from the two registers without the stack. The return destination is not computable from those registers alone. A local result is therefore not a whole-program result.

Ghidra's own [debugger emulation guide](https://ghidra.re/ghidra_docs/GhidraClass/Debugger/B2-Emulation.html) states three related limits: emulation of a program image only approximates the loader of the operating system, external library linkage requires additional modeling, and some uninitialized reads can appear as stale zero values in that workflow. The same guide notes that some language specifications were optimized for decompilation and can contain user operations that an emulator cannot execute without handlers. [VoidStar's password-cracking walkthrough](https://voidstarsec.com/blog/ghidra-pcode) is a practical example of seeded emulation. With a carefully chosen state and scope, P-code emulation evaluates a difficult routine without execution of the entire target program.

An emulation result should state the following four items, in order:

1. **The starting instruction and P-code operation.** An address alone can hide multiple operations and instruction-local branches.
2. **The supplied register and memory bytes.** A register name is not a value, and a mapped page is not necessarily initialized data.
3. **The modeled external effects.** Imports, system calls, and `CALLOTHER` operations do not acquire behavior because execution reaches them.
4. **The observed result.** A successful local path shows behavior for that seed. It does not prove that every path has been explored.

## P-code in HydIR

HydIR uses Ghidra automatically as a frontend and imports **raw** P-code with source bytes, addresses, varnodes, operation order, and register-space information. The raw operations are the input to its Rust semantics and its bounded lift. Ghidra's optional high P-code is kept as separate decompiler evidence. This design follows the division described above. A concise high-level value is useful for explanation, and the ordered raw effects are what a concrete executor must account for.

For the `TEST` example, the relevant HydIR check is specific. With `RDI = 0x48` and `RSI = 0x08`, the check is whether the modeled path sets `ZF` to zero and falls through at `0x2013d9`. With `RDI = 0x40`, the check is whether the modeled path takes the branch. Both paths were run against the saved fixture. If a required memory byte, user operation, or target is unknown, the result reports that source site and does not invent a continuation. The implementation is in the [exporter](https://github.com/Achxy/hydir-2/blob/34dbb5b11d71e43feb10e8e83e87f307b92012eb/integrations/ghidra/HydIRSnapshot.java) and the [P-code model](https://github.com/Achxy/hydir-2/blob/34dbb5b11d71e43feb10e8e83e87f307b92012eb/crates/hydir-ir/src/pcode.rs).

P-code makes the individual effects of an instruction explicit. A reader who identifies the space and width of each varnode, follows each output to the operations that read it, and separates instruction translation from decompiler analysis can trace a line of decompiled C to the operations that produce it. The same method applies to emulator scripts, slicing, decompiler debugging, and other tools built on Ghidra's frontend.

## Further reading

- [Ghidra's SLEIGH manual](https://ghidra.re/ghidra_docs/languages/html/sleigh.html), [operation reference](https://ghidra.re/ghidra_docs/languages/html/pcodedescription.html), [pseudo operations](https://ghidra.re/ghidra_docs/languages/html/pseudo-ops.html), and [analysis-only operations](https://ghidra.re/ghidra_docs/languages/html/additionalpcode.html) are the authoritative definitions used throughout this article.
- [Emulating Ghidra's PCode: Why/How](https://medium.com/@cetfor/emulating-ghidras-pcode-why-how-dd736d22dfb) is a worked introduction to seeded P-code emulation.
- [Ghidra's debugger emulation guide](https://ghidra.re/ghidra_docs/GhidraClass/Debugger/B2-Emulation.html) and [VoidStar's scripting walkthrough](https://voidstarsec.com/blog/ghidra-pcode) give practical examples of state, environment, and user operations.
- [Implementing a brainfuck CPU in Ghidra, part 2](https://spinsel.dev/2020/06/17/ghidra-brainfuck-processor-2.html) is a small SLEIGH example that shows the origin of unique varnodes and the display of raw P-code.
- [A Gentle Introduction to Static Analysis with Ghidra Pcode](https://v0iddeck.com/articles/static-analysis-ghidra-pcode) and [using high P-code to detect patterns](https://twevs.github.io/2023/03/10/using-high-p-code-to-detect-patterns-in-decompiler-output.html) are practical examples of high P-code data flow.
- [NCC Group's earlyremoval investigation](https://www.nccgroup.com/research/earlyremoval-in-the-conservatory-with-the-wrench-exploring-ghidra-s-decompiler-internals-to-make-automatic-p-code-analysis-scripts/) and [PracticalPCode](https://github.com/kohnakagawa/PracticalPCode) show what a high P-code transformation can remove and what it can make tractable.
- [A Formal Semantics for P-Code](https://link.springer.com/chapter/10.1007/978-3-031-25803-9_7) is a research treatment of high P-code semantics.
- [LLVM Language Reference](https://llvm.org/docs/LangRef.html) and [GetElementPtr FAQ](https://llvm.org/docs/GetElementPtr.html) define the contracts behind the comparison of P-code and LLVM IR.

The `TEST` sequence and its operation counts come from HydIR's [checked-in Ghidra snapshot](https://github.com/Achxy/hydir-2/blob/34dbb5b11d71e43feb10e8e83e87f307b92012eb/tests/fixtures/ghidra_prism_bit_gate_oracle_v2.json), examined at repository revision [`34dbb5b`](https://github.com/Achxy/hydir-2/tree/34dbb5b11d71e43feb10e8e83e87f307b92012eb). The flag-name transcription is editorial. The snapshot retains the exact register and unique-space offsets. The listings whose instruction addresses begin with `004011` or `004012` are verbatim from [`pcode-tour.txt`](/examples/pcode-tour.txt), the output of Ghidra 12.2 with language `x86:LE:64:default` for [`pcode-tour.elf`](/examples/pcode-tour.elf). The SHA-256 of that ELF is `951950cc8afad80765109399a7b287ea89a935cf356f34a467de0248b512f699`. The address-space table and the operation-count table reproduce the `== SPACES` and `== COUNTS` sections of the same file.
