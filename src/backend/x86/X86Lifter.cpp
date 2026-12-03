#include "X86Lifter.hpp"
#include "ir/Flagstate.hpp"

#include <Zydis/Zydis.h>
#include <elfio/elfio.hpp>

#include <algorithm>
#include <cstdio>
#include <iostream>
#include <optional>
#include <set>
#include <sstream>
#include <stdexcept>
#include <string>
#include <unordered_map>
#include <vector>


namespace XTOR_IR {

namespace  {

// Describes one ELF symbol of interest (function or global object).
// Deliberately a flat POD copy rather than a pointer into ELFIO's tables,
// so the ELFIO reader can go out of scope without dangling us.
struct SymbolInfo {
    std::string name;   
    uint64_t address;   
    uint64_t size;      // st_size; frequently 0 for hand-written asm
    unsigned char type;      // STT_FUNC or STT_OBJECT
    unsigned char binding;   // STB_LOCAL / STB_GLOBAL / STB_WEAK
};

// One decoded x86-64 instruction
struct DecodedInstr {
    uint64_t va;        
    uint8_t length;    
    ZydisDecodedInstruction zydis;     // mnemonic, attributes, counts
    ZydisDecodedOperand operands[ZYDIS_MAX_OPERAND_COUNT];
};

#if defined(ZYDIS_VERSION) && (ZYDIS_VERSION >= 0x0004000000000000ULL)
  #define XTOR_ZYDIS_V4 1
#else
  #define XTOR_ZYDIS_V4 0
#endif

// canonicalReg — collapse a register alias onto its 64-bit parent.
//
// x86-64 registers overlap: AL, AH, AX, EAX and RAX are five different
// names for (parts of) one 64-bit storage location. The IR models storage,
// not names, so every alias must map to a single vreg. The *width* of the
// access is recovered separately by typeOfReg(); this function answers
// only "which physical register is this?".
static ZydisRegister canonicalReg(ZydisRegister reg) {
    switch (reg) {
        // Legacy A/B/C/D registers each have a low byte, a high byte
        // (AH etc., bits 15:8), a 16-bit, a 32-bit and a 64-bit name.
        case ZYDIS_REGISTER_AL: case ZYDIS_REGISTER_AH:
        case ZYDIS_REGISTER_AX: case ZYDIS_REGISTER_EAX:
        case ZYDIS_REGISTER_RAX:
            return ZYDIS_REGISTER_RAX;

        case ZYDIS_REGISTER_BL: case ZYDIS_REGISTER_BH:
        case ZYDIS_REGISTER_BX: case ZYDIS_REGISTER_EBX:
        case ZYDIS_REGISTER_RBX:
            return ZYDIS_REGISTER_RBX;

        case ZYDIS_REGISTER_CL: case ZYDIS_REGISTER_CH:
        case ZYDIS_REGISTER_CX: case ZYDIS_REGISTER_ECX:
        case ZYDIS_REGISTER_RCX:
            return ZYDIS_REGISTER_RCX;

        case ZYDIS_REGISTER_DL: case ZYDIS_REGISTER_DH:
        case ZYDIS_REGISTER_DX: case ZYDIS_REGISTER_EDX:
        case ZYDIS_REGISTER_RDX:
            return ZYDIS_REGISTER_RDX;

        // SI/DI/SP/BP gained byte-sized names (SIL, DIL, SPL, BPL) only
        // in 64-bit mode, and only when a REX prefix is present.
        case ZYDIS_REGISTER_SIL: case ZYDIS_REGISTER_SI:
        case ZYDIS_REGISTER_ESI: case ZYDIS_REGISTER_RSI:
            return ZYDIS_REGISTER_RSI;

        case ZYDIS_REGISTER_DIL: case ZYDIS_REGISTER_DI:
        case ZYDIS_REGISTER_EDI: case ZYDIS_REGISTER_RDI:
            return ZYDIS_REGISTER_RDI;

        case ZYDIS_REGISTER_SPL: case ZYDIS_REGISTER_SP:
        case ZYDIS_REGISTER_ESP: case ZYDIS_REGISTER_RSP:
            return ZYDIS_REGISTER_RSP;

        case ZYDIS_REGISTER_BPL: case ZYDIS_REGISTER_BP:
        case ZYDIS_REGISTER_EBP: case ZYDIS_REGISTER_RBP:
            return ZYDIS_REGISTER_RBP;

        // R8..R15 are uniform: B = byte, W = word, D = dword, bare = qword.
        case ZYDIS_REGISTER_R8B:  case ZYDIS_REGISTER_R8W:
        case ZYDIS_REGISTER_R8D:  case ZYDIS_REGISTER_R8:
            return ZYDIS_REGISTER_R8;

        case ZYDIS_REGISTER_R9B:  case ZYDIS_REGISTER_R9W:
        case ZYDIS_REGISTER_R9D:  case ZYDIS_REGISTER_R9:
            return ZYDIS_REGISTER_R9;

        case ZYDIS_REGISTER_R10B: case ZYDIS_REGISTER_R10W:
        case ZYDIS_REGISTER_R10D: case ZYDIS_REGISTER_R10:
            return ZYDIS_REGISTER_R10;

        case ZYDIS_REGISTER_R11B: case ZYDIS_REGISTER_R11W:
        case ZYDIS_REGISTER_R11D: case ZYDIS_REGISTER_R11:
            return ZYDIS_REGISTER_R11;

        case ZYDIS_REGISTER_R12B: case ZYDIS_REGISTER_R12W:
        case ZYDIS_REGISTER_R12D: case ZYDIS_REGISTER_R12:
            return ZYDIS_REGISTER_R12;

        case ZYDIS_REGISTER_R13B: case ZYDIS_REGISTER_R13W:
        case ZYDIS_REGISTER_R13D: case ZYDIS_REGISTER_R13:
            return ZYDIS_REGISTER_R13;

        case ZYDIS_REGISTER_R14B: case ZYDIS_REGISTER_R14W:
        case ZYDIS_REGISTER_R14D: case ZYDIS_REGISTER_R14:
            return ZYDIS_REGISTER_R14;

        case ZYDIS_REGISTER_R15B: case ZYDIS_REGISTER_R15W:
        case ZYDIS_REGISTER_R15D: case ZYDIS_REGISTER_R15:
            return ZYDIS_REGISTER_R15;

        default: return reg; // XMM / segment / control regs — pass through
    }
}

static IRType typeOfReg(ZydisRegister reg) {

    switch (reg) {
        // 8-bit registers. Both the low byte (AL) and the high byte (AH)
        // are i8 accesses — they differ only in *offset*, which is handled
        // by isHighByteReg below, not by the type.
        case ZYDIS_REGISTER_AL:  case ZYDIS_REGISTER_AH:
        case ZYDIS_REGISTER_BL:  case ZYDIS_REGISTER_BH:
        case ZYDIS_REGISTER_CL:  case ZYDIS_REGISTER_CH:
        case ZYDIS_REGISTER_DL:  case ZYDIS_REGISTER_DH:
        case ZYDIS_REGISTER_SIL: case ZYDIS_REGISTER_DIL:
        case ZYDIS_REGISTER_SPL: case ZYDIS_REGISTER_BPL:
        case ZYDIS_REGISTER_R8B: case ZYDIS_REGISTER_R9B:
        case ZYDIS_REGISTER_R10B: case ZYDIS_REGISTER_R11B:
        case ZYDIS_REGISTER_R12B: case ZYDIS_REGISTER_R13B:
        case ZYDIS_REGISTER_R14B: case ZYDIS_REGISTER_R15B:
            return IRType::i8();

        // 16-bit registers
        case ZYDIS_REGISTER_AX:  case ZYDIS_REGISTER_BX:
        case ZYDIS_REGISTER_CX:  case ZYDIS_REGISTER_DX:
        case ZYDIS_REGISTER_SI:  case ZYDIS_REGISTER_DI:
        case ZYDIS_REGISTER_SP:  case ZYDIS_REGISTER_BP:
        case ZYDIS_REGISTER_R8W: case ZYDIS_REGISTER_R9W:
        case ZYDIS_REGISTER_R10W: case ZYDIS_REGISTER_R11W:
        case ZYDIS_REGISTER_R12W: case ZYDIS_REGISTER_R13W:
        case ZYDIS_REGISTER_R14W: case ZYDIS_REGISTER_R15W:
            return IRType::i16();

        // 32-bit registers
        case ZYDIS_REGISTER_EAX: case ZYDIS_REGISTER_EBX:
        case ZYDIS_REGISTER_ECX: case ZYDIS_REGISTER_EDX:
        case ZYDIS_REGISTER_ESI: case ZYDIS_REGISTER_EDI:
        case ZYDIS_REGISTER_ESP: case ZYDIS_REGISTER_EBP:
        case ZYDIS_REGISTER_R8D: case ZYDIS_REGISTER_R9D:
        case ZYDIS_REGISTER_R10D: case ZYDIS_REGISTER_R11D:
        case ZYDIS_REGISTER_R12D: case ZYDIS_REGISTER_R13D:
        case ZYDIS_REGISTER_R14D: case ZYDIS_REGISTER_R15D:
            return IRType::i32();

        default:
            // All 64-bit GPRs, XMM (modelled as i64 in this pass), etc.
            return IRType::i64();
    }
}

static bool isHighByteReg(ZydisRegister reg) {
    return reg == ZYDIS_REGISTER_AH || reg == ZYDIS_REGISTER_BH ||
           reg == ZYDIS_REGISTER_CH || reg == ZYDIS_REGISTER_DH;
}

static uint32_t gprVRegId(ZydisRegister canonReg) {
    switch (canonReg) {
        case ZYDIS_REGISTER_RAX: return GprVReg::RAX;
        case ZYDIS_REGISTER_RBX: return GprVReg::RBX;
        case ZYDIS_REGISTER_RCX: return GprVReg::RCX;
        case ZYDIS_REGISTER_RDX: return GprVReg::RDX;
        case ZYDIS_REGISTER_RSI: return GprVReg::RSI;
        case ZYDIS_REGISTER_RDI: return GprVReg::RDI;
        case ZYDIS_REGISTER_RSP: return GprVReg::RSP;
        case ZYDIS_REGISTER_RBP: return GprVReg::RBP;
        case ZYDIS_REGISTER_R8:  return GprVReg::R8;
        case ZYDIS_REGISTER_R9:  return GprVReg::R9;
        case ZYDIS_REGISTER_R10: return GprVReg::R10;
        case ZYDIS_REGISTER_R11: return GprVReg::R11;
        case ZYDIS_REGISTER_R12: return GprVReg::R12;
        case ZYDIS_REGISTER_R13: return GprVReg::R13;
        case ZYDIS_REGISTER_R14: return GprVReg::R14;
        case ZYDIS_REGISTER_R15: return GprVReg::R15;
        default:
            return UINT32_MAX;   // untracked (XMM, segment, RIP, ...)
    }
}

static std::string regName(ZydisRegister reg) {
    const char* s = ZydisRegisterGetString(reg);
    return s ? std::string(s) : "reg";
}

tatic IRType typeFromEncodedSize(uint16_t sizeInBits) {
    switch (sizeInBits) {
        case 8:  return IRType::i8();
        case 16: return IRType::i16();
        case 32: return IRType::i32();
        default: return IRType::i64();   // 64 and anything unexpected
    }
}

static IRType destWidth(const ZydisDecodedOperand& dst,
                        const ZydisDecodedOperand& src) {
    if (dst.type == ZYDIS_OPERAND_TYPE_REGISTER)
        return typeOfReg(dst.reg.value);
    if (src.type == ZYDIS_OPERAND_TYPE_REGISTER)
        return typeOfReg(src.reg.value);
    return typeFromEncodedSize(dst.size);
}
    
static IRType operandWidth(const ZydisDecodedOperand& op) {
    return (op.type == ZYDIS_OPERAND_TYPE_REGISTER)
             ? typeOfReg(op.reg.value)
             : typeFromEncodedSize(op.size);
}

static std::optional<Flags::FlagRequest> condRequestFor(ZydisMnemonic m) {
    switch (m) {
        // SETcc — store the condition as a 0/1 byte.
        case ZYDIS_MNEMONIC_SETZ:   return Flags::FlagRequest::ZF;
        case ZYDIS_MNEMONIC_SETNZ:  return Flags::FlagRequest::NOT_ZF;
        case ZYDIS_MNEMONIC_SETS:   return Flags::FlagRequest::SF;
        case ZYDIS_MNEMONIC_SETNS:  return Flags::FlagRequest::NOT_SF;
        case ZYDIS_MNEMONIC_SETO:   return Flags::FlagRequest::OF;
        case ZYDIS_MNEMONIC_SETNO:  return Flags::FlagRequest::NOT_OF;
        case ZYDIS_MNEMONIC_SETB:   return Flags::FlagRequest::CF;
        case ZYDIS_MNEMONIC_SETNB:  return Flags::FlagRequest::NOT_CF;
        case ZYDIS_MNEMONIC_SETBE:  return Flags::FlagRequest::CF_OR_ZF;
        case ZYDIS_MNEMONIC_SETNBE: return Flags::FlagRequest::NOT_CF_AND_NOT_ZF;
        case ZYDIS_MNEMONIC_SETL:   return Flags::FlagRequest::SF_XOR_OF;
        case ZYDIS_MNEMONIC_SETNL:  return Flags::FlagRequest::NOT_SF_XOR_OF;
        case ZYDIS_MNEMONIC_SETLE:  return Flags::FlagRequest::ZF_OR_SF_XOR_OF;
        case ZYDIS_MNEMONIC_SETNLE: return Flags::FlagRequest::NOT_ZF_AND_NOT_SF_XOR_OF;

        // CMOVcc — conditional register move, lifted to a branchless SELECT.
        case ZYDIS_MNEMONIC_CMOVZ:   return Flags::FlagRequest::ZF;
        case ZYDIS_MNEMONIC_CMOVNZ:  return Flags::FlagRequest::NOT_ZF;
        case ZYDIS_MNEMONIC_CMOVS:   return Flags::FlagRequest::SF;
        case ZYDIS_MNEMONIC_CMOVNS:  return Flags::FlagRequest::NOT_SF;
        case ZYDIS_MNEMONIC_CMOVO:   return Flags::FlagRequest::OF;
        case ZYDIS_MNEMONIC_CMOVNO:  return Flags::FlagRequest::NOT_OF;
        case ZYDIS_MNEMONIC_CMOVB:   return Flags::FlagRequest::CF;
        case ZYDIS_MNEMONIC_CMOVNB:  return Flags::FlagRequest::NOT_CF;
        case ZYDIS_MNEMONIC_CMOVBE:  return Flags::FlagRequest::CF_OR_ZF;
        case ZYDIS_MNEMONIC_CMOVNBE: return Flags::FlagRequest::NOT_CF_AND_NOT_ZF;
        case ZYDIS_MNEMONIC_CMOVL:   return Flags::FlagRequest::SF_XOR_OF;
        case ZYDIS_MNEMONIC_CMOVNL:  return Flags::FlagRequest::NOT_SF_XOR_OF;
        case ZYDIS_MNEMONIC_CMOVLE:  return Flags::FlagRequest::ZF_OR_SF_XOR_OF;
        case ZYDIS_MNEMONIC_CMOVNLE: return Flags::FlagRequest::NOT_ZF_AND_NOT_SF_XOR_OF;

        // Everything else: try the jump table, which returns nullopt for
        // non-conditional mnemonics.
        default: return Flags::flagRequestForJcc(m);
    }
}

static std::vector<SymbolInfo> readSymbols(const ELFIO::elfio& reader) {
    std::vector<SymbolInfo> result;

    for (const auto& sec : reader.sections) {
        // Only process symbol tables; skip everything else.
        if (sec->get_type() != ELFIO::SHT_SYMTAB &&
            sec->get_type() != ELFIO::SHT_DYNSYM)
            continue;

        ELFIO::symbol_section_accessor symtab(reader, sec.get());
        ELFIO::Elf_Xword count = symtab.get_symbols_num();

        for (ELFIO::Elf_Xword i = 0; i < count; ++i) {
            std::string name;
            ELFIO::Elf64_Addr value   = 0;
            ELFIO::Elf_Xword size    = 0;
            unsigned char bind    = 0;  // STB_LOCAL / GLOBAL
            unsigned char type    = 0;  // STT_OBJECT / STT_FUNC
            ELFIO::Elf_Half shndx   = 0;
            unsigned char other   = 0;

            symtab.get_symbol(i, name, value, size, bind, type, shndx, other);

            // SHN_UNDEF means "declared here, defined elsewhere" — an
            // import. There are no bytes to lift, so skip it. Unnamed
            // symbols are equally useless to us.
            if (shndx == ELFIO::SHN_UNDEF || name.empty()) continue;

            // We only care about functions (STT_FUNC) and data objects
            // (STT_OBJECT). Debug symbols, section symbols, etc. are skipped.
            if (type != ELFIO::STT_FUNC && type != ELFIO::STT_OBJECT) continue;

            result.push_back({name, value, size, type, bind});
        }
    }

    // Keep symbol discovery deterministic. Sizes do not define TB boundaries.
    std::sort(result.begin(), result.end(),
              [](const SymbolInfo& a, const SymbolInfo& b) {
                  return a.address < b.address;
              });
    return result;
}


// isTBTerminator — does this instruction end a *translation block*?
//
// CALL ends a TB just like a branch. Its destination is another guest PC
// for the dispatcher to look up; whether it returns later does not change
// that transfer. Static inspection uses this same rule, so it never needs
// to decide whether a destination is a function entry or an internal label.
// The same destination TB can consequently be reused by any call site.
//
// Traps and system instructions terminate too. `syscall` must, so the
// runtime can service it; `hlt`, `int` and `ud2` must, because control
// leaves the guest's own instruction stream entirely.
static bool isTBTerminator(ZydisMnemonic m) {
    switch (m) {
        // --- Unconditional and conditional branches ---------------------
        case ZYDIS_MNEMONIC_JMP:
        case ZYDIS_MNEMONIC_JB:   case ZYDIS_MNEMONIC_JBE:
        case ZYDIS_MNEMONIC_JL:   case ZYDIS_MNEMONIC_JLE:
        case ZYDIS_MNEMONIC_JNB:  case ZYDIS_MNEMONIC_JNBE:
        case ZYDIS_MNEMONIC_JNL:  case ZYDIS_MNEMONIC_JNLE:
        case ZYDIS_MNEMONIC_JNO:  case ZYDIS_MNEMONIC_JNP:
        case ZYDIS_MNEMONIC_JNS:  case ZYDIS_MNEMONIC_JNZ:
        case ZYDIS_MNEMONIC_JO:   case ZYDIS_MNEMONIC_JP:
        case ZYDIS_MNEMONIC_JS:   case ZYDIS_MNEMONIC_JZ:
        // Counter-based branches. Terminators like any other Jcc; the
        // lifter does not model them yet, so they surface as Unsupported
        // rather than being quietly treated as fallthrough.
        case ZYDIS_MNEMONIC_JCXZ: case ZYDIS_MNEMONIC_JECXZ:
        case ZYDIS_MNEMONIC_JRCXZ:
        case ZYDIS_MNEMONIC_LOOP: case ZYDIS_MNEMONIC_LOOPE:
        case ZYDIS_MNEMONIC_LOOPNE:
        // --- Calls and returns 
        case ZYDIS_MNEMONIC_CALL:
        case ZYDIS_MNEMONIC_RET:
        //Traps and system transfers 
        case ZYDIS_MNEMONIC_SYSCALL:
        case ZYDIS_MNEMONIC_INT:
        case ZYDIS_MNEMONIC_INT3:
        case ZYDIS_MNEMONIC_HLT:
        case ZYDIS_MNEMONIC_UD2:
            return true;
        default:
            return false;
    }
}

struct TBDecode {
    std::vector<DecodedInstr> instrs;

    // The last instruction in `instrs` is a control transfer. When false,
    // the block was cut by a budget and control simply continues at the
    // next address.
    bool endedOnTerminator = false;

    // Zydis rejected the bytes at `failVA`. The block contains everything
    // decoded up to that point (possibly nothing).
    bool decodeFailed = false;
    uint64_t failVA       = 0;

    // Decoding stopped because the buffer ran out part-way through an
    // instruction. Distinct from decodeFailed: this means the CALLER
    // clipped the range (at a page edge, say), not that the guest code is
    // malformed.
    bool truncated = false;
};

class X86Disassembler {
public:
    // Initialise a 64-bit long-mode decoder once and reuse it for every
    // TB. ZydisDecoder is stateless across calls, so one instance
    // serves the whole program.
    X86Disassembler() {
#if XTOR_ZYDIS_V4
        // Zydis 4: second size argument is the *stack* width.
        ZydisDecoderInit(&m_decoder,
                         ZYDIS_MACHINE_MODE_LONG_64,
                         ZYDIS_STACK_WIDTH_64);
#else
        // Zydis 3: second size argument is the *address* width.
        ZydisDecoderInit(&m_decoder,
                         ZYDIS_MACHINE_MODE_LONG_64,
                         ZYDIS_ADDRESS_WIDTH_64);
#endif
    }

    // disassembleTB — decode exactly ONE translation block.
    //
    // Both file-backed and mapped-memory lifting use these stopping rules:
    //
    //  1. It stops at the first control transfer (isTBTerminator). In a DBT
    //     the dispatcher decides what runs next, so there is nothing to
    //     gain by decoding past the branch — and plenty to lose, since the
    //     bytes after an unconditional `jmp` or `ret` are frequently not
    //     instructions at all (alignment padding, a jump table, the next
    //     function's prologue reached only by some other branch).
    //
    //  2. It stops after `maxInstructions`. Straight-line code has no
    //     natural end; some budget is mandatory.
    //
    //  3. An undecodable byte ENDS the block instead of being replaced with
    //     a NOP and skipped.
    //
    //     A decode failure is reported in TB metadata for both input paths.
    //     Neither path invents a NOP and guesses where execution resumes.
    //     A separate valid discovery seed may still start after the failure.
    //
    // The buffer has TWO lengths, and the distinction between them fixes a
    // real bug rather than being a nicety:
    //
    //   blockBytes  how many bytes of the buffer belong to THIS block.
    //               The page boundary and the byte budget apply here, and
    //               only here. The loop runs over these.
    //   len         how many bytes exist in the buffer. Up to 15 more than
    //               blockBytes (the longest x86 instruction), because the
    //               caller deliberately fetched spillover room.
    //
    // The spillover belongs to no block. It is there so that an
    // instruction which BEGINS inside blockBytes can still be read to its
    // end when it happens to run long — a 10-byte `mov rax, imm64`
    // starting 4 bytes before the page edge reads 6 bytes of spillover and
    // is perfectly legal.
    //
    // Collapsing the two — passing len == blockBytes — looks harmless and
    // hangs the translator. That last instruction would get 4 of the 10
    // bytes it needs, fail to decode, and the block would end having
    // consumed ZERO instructions. The dispatcher would then translate the
    // same address again, forever, at 100% CPU.
    //
    // Reading into the spillover while refusing to START an instruction
    // there is what guarantees forward progress.
    //
    // Running out mid-instruction anyway (the next page really is
    // unmapped) is reported via TBDecode::truncated rather than treated as
    // corrupt guest code.
    TBDecode disassembleTB(const uint8_t* data,
                           size_t len,
                           uint64_t baseVA,
                           uint32_t maxInstructions,
                           size_t blockBytes) const {
        TBDecode out;
        size_t offset = 0;

        while (offset < blockBytes && out.instrs.size() < maxInstructions) {
            DecodedInstr di{};
            di.va = baseVA + offset;

            ZyanStatus status;
#if XTOR_ZYDIS_V4
            status = ZydisDecoderDecodeFull(&m_decoder,
                                            data + offset,
                                            len - offset,
                                            &di.zydis,
                                            di.operands);
#else
            status = ZydisDecoderDecodeBuffer(&m_decoder,
                                              data + offset,
                                              len - offset,
                                              &di.zydis);
            if (ZYAN_SUCCESS(status)) {
                for (uint8_t i = 0; i < ZYDIS_MAX_OPERAND_COUNT; ++i)
                    di.operands[i] = di.zydis.operands[i];
            }
#endif

            if (!ZYAN_SUCCESS(status)) {
                // Distinguish "the guest's bytes are bad" from "we simply
                // did not hand the decoder enough bytes". x86 instructions
                // reach 15 bytes, so any failure with fewer than 15 left in
                // the buffer is presumed to be a clipping artefact — the
                // caller can retry with a larger window if it wants to.
                out.failVA = di.va;
                if (len - offset < 15)
                    out.truncated = true;
                else
                    out.decodeFailed = true;
                break;
            }

            di.length = static_cast<uint8_t>(di.zydis.length);
            out.instrs.push_back(di);
            offset += di.length;

            // Terminator check happens AFTER the push: the branch itself
            // belongs to this block, and the lifter needs it in order to
            // emit the exit.
            if (isTBTerminator(di.zydis.mnemonic)) {
                out.endedOnTerminator = true;
                break;
            }
        }
        return out;
    }

private:
    ZydisDecoder m_decoder;
};




}
    
}
