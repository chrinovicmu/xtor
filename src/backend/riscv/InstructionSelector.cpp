#include "backend/riscv/InstructionSelector.hpp"

#include <algorithm>
#include <bit>
#include <limits>
#include <sstream>
#include <stdexcept>
#include <unordered_set>

namespace XTOR_RV {
namespace {

using namespace XTOR_IR;
using R = RvOpcode;
using P = InstructionPattern;

// Each row describes one integer operation's native alternatives.
struct BinaryRule {
    Opcode ir;
    R reg64;
    R reg32;
    std::optional<R> imm64;
    std::optional<R> imm32;
    bool commutative;
};

constexpr BinaryRule kBinaryRules[] = {
    {Opcode::ADD,  R::ADD,  R::ADDW,  R::ADDI,  R::ADDIW, true},
    {Opcode::SUB,  R::SUB,  R::SUBW,  R::ADDI,  R::ADDIW, false},
    {Opcode::AND,  R::AND,  R::AND,   R::ANDI,  R::ANDI,  true},
    {Opcode::OR,   R::OR,   R::OR,    R::ORI,   R::ORI,   true},
    {Opcode::XOR,  R::XOR,  R::XOR,   R::XORI,  R::XORI,  true},
    {Opcode::SHL,  R::SLL,  R::SLLW,  R::SLLI,  R::SLLIW, false},
    {Opcode::LSHR, R::SRL,  R::SRLW,  R::SRLI,  R::SRLIW, false},
    {Opcode::ASHR, R::SRA,  R::SRAW,  R::SRAI,  R::SRAIW, false},
    {Opcode::MUL,  R::MUL,  R::MULW,  std::nullopt, std::nullopt, true},
    {Opcode::SDIV, R::DIV,  R::DIVW,  std::nullopt, std::nullopt, false},
    {Opcode::UDIV, R::DIVU, R::DIVUW, std::nullopt, std::nullopt, false},
    {Opcode::SREM, R::REM,  R::REMW,  std::nullopt, std::nullopt, false},
    {Opcode::UREM, R::REMU, R::REMUW, std::nullopt, std::nullopt, false},
};

// The same predicate chooses W forms, native shift-count masks and fixups.
bool isShift(Opcode op) {
    return op == Opcode::SHL || op == Opcode::LSHR || op == Opcode::ASHR;
}

// These operations preserve sign-extended operands without a result fixup.
bool isBitwise(Opcode op) {
    return op == Opcode::AND || op == Opcode::OR || op == Opcode::XOR;
}

// Scalar bit transport is broader than arithmetic: an f32 can be moved as
// 32 raw bits through a GPR even when the target has no floating-point unit.
bool isScalar(IRType type) {
    return type.isInteger() || type.isPointer() || type.isFloat();
}

// Convert the low `width` bits to the canonical sign-extended representation.
// Unsigned masking/subtraction avoids signed overflow at INT64_MIN and avoids
// shifting by 64. bit_cast preserves bit patterns without implementation-
// defined conversion from an out-of-range unsigned value to a signed value.
int64_t canonicalConstant(int64_t value, unsigned width) {
    if (width == 64)
        return value;
    const uint64_t sign = uint64_t{1} << (width - 1);
    const uint64_t bits = static_cast<uint64_t>(value) & ((sign << 1) - 1);
    return std::bit_cast<int64_t>((bits ^ sign) - sign);
}

// Check count before indexing: malformed IR is a diagnostic, not an invalid
// memory access in the translator. Arithmetic has no implicit type coercions.
bool sameOperands(const IRInst& inst, size_t count, IRType type) {
    if (inst.operands().size() != count)
        return false;
    for (const IRValue& operand : inst.operands())
        if (operand.type() != type)
            return false;
    return true;
}

// Explicitly enumerate predicates so a malformed numeric enum is rejected.
bool validCondition(IcmpCond condition) {
    switch (condition) {
        case IcmpCond::EQ: case IcmpCond::NE:
        case IcmpCond::SLT: case IcmpCond::SLE:
        case IcmpCond::SGT: case IcmpCond::SGE:
        case IcmpCond::ULT: case IcmpCond::ULE:
        case IcmpCond::UGT: case IcmpCond::UGE:
            return true;
    }
    return false;
}

// Select signed loads because narrow GPR values use sign-extended canonical
// form. Stores only observe the low bytes, so their opcodes have no signedness.
R memoryOpcode(IRType type, bool store) {
    switch (type.byteWidth()) {
        case 1: return store ? R::SB : R::LB;
        case 2: return store ? R::SH : R::LH;
        case 4: return store ? R::SW : R::LW;
        case 8: return store ? R::SD : R::LD;
    }
    throw std::logic_error("unsupported scalar memory width");
}

// Match the non-feature aspects of an instruction already authorized by the
// legalizer. Metadata accessors throw when a wrong factory omitted a field;
// the public wrapper turns those exceptions into an inspectable failed match.
void matchLegalInstruction(const IRInst& inst, InstructionMatch& match) {
    const IRType type = inst.resultType();
    const size_t count = inst.operands().size();

    // Table-driven arithmetic: the first suitable row determines the recipe.
    for (const BinaryRule& rule : kBinaryRules) {
        if (rule.ir != inst.opcode())
            continue;
        if (!inst.hasResult() || !type.isInteger() || !sameOperands(inst, 2, type)) {
            match.problem = "integer arithmetic requires a result and two matching operands";
            return;
        }
        const unsigned width = type.bitWidth();
        // x86 byte/halfword shifts also mask counts to five bits. Using W
        // forms models this even for counts >= the narrow value's own width.
        const bool word = width == 32 || (isShift(rule.ir) && width < 32);
        match.opcode = word ? rule.reg32 : rule.reg64;
        match.pattern = P::BinaryRegister;
        const auto immediateOp = word ? rule.imm32 : rule.imm64;
        if (!immediateOp)
            return;

        // Commuting is safe only for the four explicitly marked operations;
        // SUB/DIV/shifts must retain the original left/right operand order.
        match.swapOperands = rule.commutative && !inst.operand(1).isImm() &&
                             inst.operand(0).isImm();
        const IRValue& rhs = inst.operand(match.swapOperands ? 0 : 1);
        if (!rhs.isImm())
            return;
        int64_t immediate = canonicalConstant(rhs.asImm().value(), width);
        if (isShift(rule.ir)) {
            // Immediate and register counts use identical native masks.
            immediate = static_cast<int64_t>(static_cast<uint64_t>(immediate) &
                                             (word ? 31 : 63));
        } else if (rule.ir == Opcode::SUB) {
            // SUB x,C -> ADDI x,-C only when negation fits the I field.
            // Test C first: negating INT64_MIN in C++ would be undefined.
            if (immediate < -2047 || immediate > 2048)
                return;
            immediate = -immediate;
        } else if (!fitsImm12(immediate)) {
            return;
        }
        match.pattern = P::BinaryImmediate;
        match.opcode = *immediateOp;
        match.immediate = immediate;
        return;
    }

    // Non-arithmetic recipes carry their own operand and metadata contracts.
    // No default success exists: a new IR opcode must acquire a real pattern.
    switch (inst.opcode()) {
        case Opcode::MOV:
            if (inst.hasResult() && isScalar(type) && sameOperands(inst, 1, type))
                match.pattern = P::Move;
            break;
        case Opcode::NEG: case Opcode::NOT:
            if (inst.hasResult() && type.isInteger() && sameOperands(inst, 1, type))
                match.pattern = inst.opcode() == Opcode::NEG ? P::Negate : P::BitwiseNot;
            break;
        case Opcode::ICMP:
            if (inst.hasResult() && type == IRType::i1() && count == 2 &&
                (inst.operand(0).type().isInteger() || inst.operand(0).type().isPointer()) &&
                sameOperands(inst, 2, inst.operand(0).type()) && validCondition(inst.icmpCond()))
                match.pattern = P::IntegerCompare;
            break;
        case Opcode::ZEXT: case Opcode::SEXT: case Opcode::TRUNC:
        case Opcode::INTTOPTR: case Opcode::PTRTOINT: case Opcode::BITCAST: {
            if (!inst.hasResult() || !isScalar(type) || count != 1 ||
                !isScalar(inst.operand(0).type()))
                break;
            const IRType source = inst.operand(0).type();
            const unsigned from = source.bitWidth(), to = type.bitWidth();
            bool valid = false;
            switch (inst.opcode()) {
                // Equal-width casts are allowed: the lifter emits zext i8
                // to i8 for a byte shift count, which is simply an identity.
                case Opcode::ZEXT: case Opcode::SEXT:
                    valid = source.isInteger() && type.isInteger() && from <= to;
                    break;
                case Opcode::TRUNC:
                    valid = source.isInteger() && type.isInteger() && from >= to;
                    break;
                case Opcode::INTTOPTR: valid = source.isInteger() && type.isPointer(); break;
                case Opcode::PTRTOINT: valid = source.isPointer() && type.isInteger(); break;
                case Opcode::BITCAST: valid = from == to; break;
                default: break; // The enclosing switch admits only these casts.
            }
            if (valid)
                match.pattern = P::Cast;
            break;
        }
        case Opcode::LOAD:
            if (inst.hasResult() && isScalar(type) && count == 1 &&
                inst.operand(0).type().isPointer()) {
                (void)inst.memFlags(); // Require memory metadata before emission.
                match.pattern = P::Load;
                match.opcode = memoryOpcode(type, false);
            }
            break;
        case Opcode::STORE:
            if (!inst.hasResult() && type.isVoid() && count == 2 &&
                isScalar(inst.operand(0).type()) && inst.operand(1).type().isPointer()) {
                (void)inst.memFlags();
                match.pattern = P::Store;
                match.opcode = memoryOpcode(inst.operand(0).type(), true);
            }
            break;
        case Opcode::JMP:
            if (!inst.hasResult() && type.isVoid() && count == 0) {
                (void)inst.branchTrue(); // Reject an absent/empty label.
                match.pattern = P::Jump;
            }
            break;
        case Opcode::CJMP:
            if (!inst.hasResult() && type.isVoid() && count == 1 &&
                inst.operand(0).type() == IRType::i1()) {
                (void)inst.branchTrue();
                (void)inst.branchFalse();
                match.pattern = P::ConditionalBranch;
            }
            break;
        case Opcode::RET:
            if (!inst.hasResult() && type.isVoid() && count == 1 &&
                inst.operand(0).type() == IRType::i64())
                match.pattern = P::Return;
            break;
        case Opcode::SELECT:
            // legalizationFor already checked its three operands, scalar
            // result, and Zicond. FP selects are routed to a fallback there.
            match.pattern = P::Select;
            break;
        case Opcode::NOP:
            if (!inst.hasResult() && type.isVoid() && count == 0)
                match.pattern = P::Nop;
            break;
        case Opcode::CALL:
            match.problem = "CALL has no host-helper ABI/resolution pattern; guest symbols are not host code";
            break;
        case Opcode::FADD: case Opcode::FSUB: case Opcode::FMUL: case Opcode::FDIV:
        case Opcode::FNEG: case Opcode::FCMP: case Opcode::FPEXT: case Opcode::FPTRUNC:
        case Opcode::FPTOSI: case Opcode::FPTOUI: case Opcode::SITOFP: case Opcode::UITOFP:
            match.problem = "hardware-legal floating-point operation has no FP MachineInst pattern yet";
            break;
        default:
            match.problem = "no implemented machine pattern";
            break;
    }
    if (!match.matched() && match.problem.empty())
        match.problem = "invalid operand/result types, count, or instruction metadata";
}

} // namespace

InstructionMatch matchInstruction(const XTOR_IR::IRInst& instruction,
                                  const RvTarget& target) {
    InstructionMatch match;
    // This gate is intentionally before all native patterns, including M and
    // Zicond. Querying a match never executes an expansion hook itself.
    match.legalization = legalizationFor(instruction, target);
    if (match.legalization.action != LegalizeAction::Legal) {
        match.problem = match.legalization.reason;
        return match;
    }
    try {
        matchLegalInstruction(instruction, match);
    } catch (const std::logic_error& error) {
        // Invalid metadata comes from malformed IR, not a pattern to guess at.
        match.pattern = InstructionPattern::None;
        match.opcode.reset();
        match.problem = error.what();
    }
    return match;
}

namespace {

// Count the actual register names, rather than trusting TranslationBlock's private
// allocator cursor: clients can construct VReg IDs by hand. Definition/use
// counts also make combining two instructions safe in this non-SSA IR.
struct RegisterInfo {
    IRType type = IRType::void_();
    size_t definitions = 0;
    size_t uses = 0;
};

struct RegisterUsage {
    std::unordered_map<uint32_t, RegisterInfo> registers;
    uint64_t nextId = 20; // 0..19 are reserved guest GPRs and flags.
};

// Recognize control-flow boundaries without relying on mutable predecessor
// lists, which clients can leave stale when rewriting a TB.
bool isTerminator(Opcode op) {
    return op == Opcode::JMP || op == Opcode::CJMP || op == Opcode::RET;
}

// Validate structure and register typing, and collect names for allocation.
// Live-ins are allowed: the runtime will supply guest registers and flags.
// This is not an SSA dominance verifier and does not invent missing live-ins.
RegisterUsage inspectTranslationBlock(const TranslationBlock& tb) {
    if (tb.blocks().empty())
        throw std::runtime_error("selection requires a translation-block body");
    RegisterUsage usage;
    const auto record = [&](uint32_t id, IRType type, bool definition) {
        if (!isScalar(type))
            throw std::runtime_error("virtual register has a non-scalar type");
        auto& info = usage.registers[id];
        if (!info.type.isVoid() && info.type != type)
            throw std::runtime_error("conflicting types for virtual register " + std::to_string(id));
        info.type = type;
        if (definition) ++info.definitions;
        else ++info.uses;
        // Keep this in 64 bits to detect exhaustion instead of wrapping to v0.
        usage.nextId = std::max(usage.nextId, uint64_t{id} + 1);
    };
    std::unordered_set<std::string> labels;
    for (const IRBasicBlock& block : tb.blocks()) {
        if (block.name().empty() || !labels.insert(block.name()).second)
            throw std::runtime_error("empty or duplicate basic-block label: " + block.name());
    }
    for (const IRBasicBlock& block : tb.blocks()) {
        if (!block.isTerminated())
            throw std::runtime_error("block '" + block.name() + "' has no terminator");
        for (size_t index = 0; index < block.instructions().size(); ++index) {
            const IRInst& inst = block.instructions()[index];
            if (isTerminator(inst.opcode()) && index + 1 != block.instructions().size())
                throw std::runtime_error("instructions follow a terminator in block '" + block.name() + "'");
            if (inst.hasResult())
                record(inst.dst().id(), inst.resultType(), true);
            for (const IRValue& operand : inst.operands()) {
                if (!isScalar(operand.type()))
                    throw std::runtime_error("non-scalar operand in block '" + block.name() + "'");
                if (operand.isVReg())
                    record(operand.asVReg().id(), operand.type(), false);
                if (operand.isGlobal() && !operand.type().isPointer())
                    throw std::runtime_error("global symbol operand must have pointer type");
            }
            if (inst.opcode() == Opcode::JMP || inst.opcode() == Opcode::CJMP) {
                if (!labels.contains(inst.branchTrue()) ||
                    (inst.opcode() == Opcode::CJMP && !labels.contains(inst.branchFalse())))
                    throw std::runtime_error("branch to an unknown label in block '" + block.name() + "'");
            }
            if (inst.opcode() == Opcode::RET) {
                const auto& operands = inst.operands();
                // A TB exits to a guest address, regardless of whether its
                // bytes came from a guest entry, internal label, or return.
                if (operands.size() != 1 || operands[0].type() != IRType::i64())
                    throw std::runtime_error("RET requires one i64 next-guest-PC operand");
            }
        }
    }
    return usage;
}

// Diagnostics use only safe fields, never the IR printer's assumed operand
// positions. The block/index still locates failures with sourceAddr == 0.
std::string instructionContext(const IRBasicBlock& block, size_t index) {
    const IRInst& inst = block.instructions()[index];
    std::ostringstream text;
    text << block.name() << '[' << index << "] at guest 0x" << std::hex
         << inst.sourceAddr() << ": " << XTOR_IR::toString(inst.opcode()) << ": ";
    return text.str();
}

// Ordered comparisons share their operand swap/inversion between the value
// pattern and the branch pattern. EQ/NE use separate XOR/zero-test recipes.
struct CompareRule {
    R compare;
    R branch;
    bool swap;
    bool invert;
};

CompareRule compareRule(IcmpCond condition) {
    switch (condition) {
        case IcmpCond::EQ:  return {R::SLTU, R::BEQ,  false, false};
        case IcmpCond::NE:  return {R::SLTU, R::BNE,  false, false};
        case IcmpCond::SLT: return {R::SLT,  R::BLT,  false, false};
        case IcmpCond::SLE: return {R::SLT,  R::BGE,  true,  true};
        case IcmpCond::SGT: return {R::SLT,  R::BLT,  true,  false};
        case IcmpCond::SGE: return {R::SLT,  R::BGE,  false, true};
        case IcmpCond::ULT: return {R::SLTU, R::BLTU, false, false};
        case IcmpCond::ULE: return {R::SLTU, R::BGEU, true,  true};
        case IcmpCond::UGT: return {R::SLTU, R::BLTU, true,  false};
        case IcmpCond::UGE: return {R::SLTU, R::BGEU, false, true};
    }
    throw std::logic_error("invalid integer comparison predicate");
}

// One emitter owns all fresh machine temporaries for the TB. It never
// allocates through the caller's TranslationBlock and never publishes partial code.
class InstructionEmitter {
public:
    InstructionEmitter(const TranslationBlock& input, const SelectionOptions& options,
                       RegisterUsage usage)
        : m_options(options), m_usage(std::move(usage)) {
        m_function.name = input.name();
        // Reserved-but-unused IDs do not count toward maxVirtReg. Names that
        // existed in IR (including live-ins) do count even after combining.
        for (const auto& [id, info] : m_usage.registers) {
            (void)info;
            m_function.maxVirtReg = std::max(m_function.maxVirtReg, id);
        }
    }

    // Starting a block changes only the emission destination; labels remain
    // symbolic until layout, and every original IR block keeps its name.
    void beginBlock(const IRBasicBlock& block) {
        m_function.blocks.push_back({block.name(), {}, 0});
        m_output = &m_function.blocks.back().insts;
    }

    // A comparison can disappear only when its entire result is consumed by
    // the adjacent branch. Counting over the whole TB protects other
    // blocks, reused IDs, live-ins, and the implicit guest-state registers.
    bool canFuseBranch(const IRInst& compare, const IRInst& branch) const {
        if (compare.opcode() != Opcode::ICMP || branch.opcode() != Opcode::CJMP ||
            !compare.hasResult() || compare.dst().id() < 20 ||
            branch.operands().size() != 1 || !branch.operand(0).isVReg() ||
            branch.operand(0).asVReg().id() != compare.dst().id())
            return false;
        const auto& info = m_usage.registers.at(compare.dst().id());
        return info.definitions == 1 && info.uses == 1;
    }

    // The fused pattern emits the predicate directly in B format and then a
    // jump to the false successor. No fallthrough/layout assumption is needed.
    void emitCompareBranch(const IRInst& compare, const IRInst& branch) {
        m_sourceAddr = compare.sourceAddr();
        const CompareRule rule = compareRule(compare.icmpCond());
        const MReg lhs = valueReg(compare.operand(rule.swap ? 1 : 0));
        const MReg rhs = valueReg(compare.operand(rule.swap ? 0 : 1));
        m_sourceAddr = branch.sourceAddr();
        append(mkB(rule.branch, lhs, rhs, branch.branchTrue()));
        append(mkJump(branch.branchFalse()));
    }

    void emitInstruction(const IRInst& inst, const InstructionMatch& match) {
        m_sourceAddr = inst.sourceAddr();
        const MReg dst = inst.hasResult() ? MReg::virt(inst.dst().id()) : MReg::none();
        switch (match.pattern) {
            case P::Move:
                move(dst, valueReg(inst.operand(0)));
                return;
            case P::BinaryImmediate: case P::BinaryRegister:
                emitBinary(inst, match, dst);
                return;
            case P::Negate: {
                const unsigned width = inst.resultType().bitWidth();
                append(mkR(width == 32 ? R::SUBW : R::SUB, dst,
                           MReg::phys(Reg::zero), valueReg(inst.operand(0))));
                if (width < 32) signExtend(dst, dst, width);
                return;
            }
            case P::BitwiseNot:
                append(mkNot(dst, valueReg(inst.operand(0))));
                return;
            case P::IntegerCompare:
                emitCompare(inst, dst);
                return;
            case P::Cast:
                emitCast(inst, dst);
                return;
            case P::Load: case P::Store:
                emitMemory(inst, match, dst);
                return;
            case P::Jump:
                append(mkJump(inst.branchTrue()));
                return;
            case P::ConditionalBranch:
                append(mkBnez(valueReg(inst.operand(0)), inst.branchTrue()));
                append(mkJump(inst.branchFalse()));
                return;
            case P::Return:
                if (!inst.operands().empty())
                    move(MReg::phys(Reg::a0), valueReg(inst.operand(0)));
                append(mkRet());
                return;
            case P::Select: {
                const MReg condition = valueReg(inst.operand(0));
                const MReg whenTrue = valueReg(inst.operand(1));
                const MReg whenFalse = valueReg(inst.operand(2));
                // Do not write dst until BOTH condition reads are complete:
                // a non-SSA SELECT can overwrite its own condition or an arm.
                const MReg truePart = temporary(), falsePart = temporary();
                append(mkR(R::CZERO_EQZ, truePart, whenTrue, condition));
                append(mkR(R::CZERO_NEZ, falsePart, whenFalse, condition));
                append(mkR(R::OR, dst, truePart, falsePart));
                return;
            }
            case P::Nop:
                append(mkNop());
                return;
            case P::None:
                throw std::logic_error("attempted emission of an unmatched instruction");
        }
    }

    // Transfer ownership only after every block has been emitted successfully.
    MachineFunction finish() { return std::move(m_function); }

private:
    const SelectionOptions& m_options;
    RegisterUsage m_usage;
    MachineFunction m_function;
    std::vector<MachineInst>* m_output = nullptr;
    uint64_t m_sourceAddr = 0;

    // Each added instruction inherits the guest origin of its lowering recipe.
    void append(MachineInst instruction) {
        instruction.sourceAddr = m_sourceAddr;
        m_output->push_back(std::move(instruction));
    }

    // Fresh IDs start beyond every original definition AND use. Exhaustion is
    // reported before casting the counter down to MachineInst's uint32_t ID.
    MReg temporary() {
        if (m_usage.nextId > std::numeric_limits<uint32_t>::max())
            throw std::runtime_error("machine virtual register IDs exhausted");
        const uint32_t id = static_cast<uint32_t>(m_usage.nextId++);
        m_function.maxVirtReg = std::max(m_function.maxVirtReg, id);
        return MReg::virt(id);
    }

    // Eliding a true self-copy is safe even with reassignable IR names.
    void move(MReg dst, MReg source) {
        if (!(dst == source))
            append(mkMove(dst, source));
    }

    // Use x0 for zero; all other constants get an independent temporary.
    // emitLoadImm already implements the signed LUI/ADDI carry rules for RV64.
    MReg constantReg(int64_t value) {
        if (value == 0)
            return MReg::phys(Reg::zero);
        const MReg reg = temporary();
        emitLoadImm(*m_output, reg, value, m_sourceAddr);
        return reg;
    }

    // Resolve operands as raw canonical GPR values. A global stays a guest
    // address here; only emitMemory adds the guest-to-host mapping offset.
    MReg valueReg(const IRValue& value) {
        if (value.isVReg())
            return MReg::virt(value.asVReg().id());
        if (value.isImm())
            return constantReg(canonicalConstant(value.asImm().value(), value.type().bitWidth()));
        const auto found = m_options.symbolAddresses.find(value.asGlobal().name());
        if (found == m_options.symbolAddresses.end())
            throw std::runtime_error("unresolved guest symbol: " + value.asGlobal().name());
        return constantReg(std::bit_cast<int64_t>(found->second));
    }

    // Keep the low width bits and sign-extend them. ADDIW provides the free
    // RV64 32-bit form; smaller widths use base-ISA shifts, independent of Zbb.
    void signExtend(MReg dst, MReg source, unsigned width) {
        if (width == 64) {
            move(dst, source);
        } else if (width == 32) {
            append(mkI(R::ADDIW, dst, source, 0));
        } else {
            append(mkI(R::SLLI, dst, source, 64 - width));
            append(mkI(R::SRAI, dst, dst, 64 - width));
        }
    }

    // Unsigned division and logical right shift must not consume the high
    // sign copies of an i8/i16. W forms already isolate i32 inputs themselves.
    // A fresh destination protects other uses of the original narrow value.
    MReg zeroExtend(MReg source, unsigned width) {
        if (width == 64)
            return source;
        const MReg result = temporary();
        if (width <= 8) {
            append(mkI(R::ANDI, result, source, (int64_t{1} << width) - 1));
        } else {
            append(mkI(R::SLLI, result, source, 64 - width));
            append(mkI(R::SRLI, result, result, 64 - width));
        }
        return result;
    }

    // Integer arithmetic works at native width, then restores the narrower
    // result invariant only when the native operation did not already do so.
    void emitBinary(const IRInst& inst, const InstructionMatch& match, MReg dst) {
        const unsigned width = inst.resultType().bitWidth();
        MReg lhs = valueReg(inst.operand(match.swapOperands ? 1 : 0));
        if (width < 32 && (inst.opcode() == Opcode::LSHR ||
            inst.opcode() == Opcode::UDIV || inst.opcode() == Opcode::UREM))
            lhs = zeroExtend(lhs, width);

        if (match.pattern == P::BinaryImmediate) {
            append(mkI(*match.opcode, dst, lhs, match.immediate));
        } else {
            MReg rhs = valueReg(inst.operand(match.swapOperands ? 0 : 1));
            if (width < 32 && (inst.opcode() == Opcode::UDIV || inst.opcode() == Opcode::UREM))
                rhs = zeroExtend(rhs, width);
            append(mkR(*match.opcode, dst, lhs, rhs));
        }
        // W operations already sign-extend i32. AND/OR/XOR preserve any
        // canonical width. Other byte/halfword/i1 results need truncation.
        if (width < 32 && !isBitwise(inst.opcode()))
            signExtend(dst, dst, width);
    }

    // Native comparisons produce 0/1. Negation converts that into the IR's
    // canonical sign-extended i1 representation: false=0, true=UINT64_MAX.
    void emitCompare(const IRInst& inst, MReg dst) {
        const CompareRule rule = compareRule(inst.icmpCond());
        const MReg lhs = valueReg(inst.operand(rule.swap ? 1 : 0));
        const MReg rhs = valueReg(inst.operand(rule.swap ? 0 : 1));
        if (inst.icmpCond() == IcmpCond::EQ || inst.icmpCond() == IcmpCond::NE) {
            append(mkR(R::XOR, dst, lhs, rhs));
            append(inst.icmpCond() == IcmpCond::EQ ? mkSeqz(dst, dst) : mkSnez(dst, dst));
        } else {
            // For SAME-width canonical inputs, unsigned order is preserved
            // by sign extension too: the negative-bit half maps above every
            // positive-bit value, in the same order. No zero fixup is needed.
            append(mkR(rule.compare, dst, lhs, rhs));
            if (rule.invert)
                append(mkI(R::XORI, dst, dst, 1));
        }
        append(mkNeg(dst, dst));
    }

    // Casts change the interpretation of low bits. SEXT is already represented
    // by the input invariant; ZEXT must actively clear its sign copies when
    // widening (notably x86's write to eax before updating 64-bit guest RAX).
    void emitCast(const IRInst& inst, MReg dst) {
        const unsigned from = inst.operand(0).type().bitWidth();
        const unsigned to = inst.resultType().bitWidth();
        const MReg source = valueReg(inst.operand(0));
        switch (inst.opcode()) {
            case Opcode::ZEXT: case Opcode::INTTOPTR:
                move(dst, from < to ? zeroExtend(source, from) : source);
                return;
            case Opcode::TRUNC: case Opcode::PTRTOINT:
                if (to < from) signExtend(dst, source, to);
                else move(dst, source);
                return;
            case Opcode::SEXT: case Opcode::BITCAST:
                move(dst, source);
                return;
            default:
                throw std::logic_error("unexpected cast pattern");
        }
    }

    // LOAD/STORE access guest memory. Apply the caller-supplied affine mapping
    // once, preserving guest pointer values used elsewhere in the same IR.
    void emitMemory(const IRInst& inst, const InstructionMatch& match, MReg dst) {
        if (!m_options.guestMemoryOffset)
            throw std::runtime_error("LOAD/STORE requires an explicit guestMemoryOffset");
        const bool store = match.pattern == P::Store;
        const IRType type = store ? inst.operand(0).type() : inst.resultType();
        const uint64_t offset = *m_options.guestMemoryOffset;
        const unsigned bytes = type.byteWidth();
        if (!m_options.allowUnalignedMemory &&
            (inst.memFlags().alignment() < bytes || offset % bytes != 0))
            throw std::runtime_error("memory access lacks natural host alignment; execution environment must explicitly allow unaligned memory");

        MReg address = valueReg(inst.operand(store ? 1 : 0));
        const int64_t displacement = std::bit_cast<int64_t>(offset);
        int64_t memoryOffset = displacement;
        if (!fitsImm12(displacement)) {
            const MReg bias = constantReg(displacement);
            const MReg hostAddress = temporary();
            append(mkR(R::ADD, hostAddress, address, bias));
            address = hostAddress;
            memoryOffset = 0;
        }
        if (store) {
            MReg value = valueReg(inst.operand(0));
            // i1 lives in one byte in memory: write 0/1, not its GPR sign
            // extension 0xff. Wider stores already discard their high bits.
            if (type == IRType::i1())
                value = zeroExtend(value, 1);
            MachineInst access = mkStore(*match.opcode, value, address, memoryOffset);
            access.volatileMemory = inst.memFlags().isVolatile();
            append(std::move(access));
        } else {
            MachineInst access = mkLoad(*match.opcode, dst, address, memoryOffset);
            access.volatileMemory = inst.memFlags().isVolatile();
            append(std::move(access));
            // LB sign-extends eight bits; an i1 load must instead extend bit0.
            if (type == IRType::i1())
                signExtend(dst, dst, 1);
        }
    }
};

} // namespace

SelectionResult selectInstructions(const XTOR_IR::TranslationBlock& tb,
                                   const RvTarget& target,
                                   const SelectionOptions& options) {
    SelectionResult result;
    std::string context = tb.name() + ": ";
    try {
        if (const std::string reason = target.unsupportedReason(); !reason.empty())
            throw std::runtime_error(reason);
        // Validate the original too: cast CSE must not hide conflicting types
        // or erase a malformed TB's observable definition by accident.
        (void)inspectTranslationBlock(tb);
        TranslationBlock legalized = tb;

        // THE LEGALIZATION CALL: dispatch expandMultiply, lowerDivisionToHelper,
        // lowerRemainderToHelper, lowerFloatingPointToHelper, or expandSelect
        // as required by the target's features and the operation's types.
        // Their current failing placeholders remain unchanged. A false result
        // must stop here; the selector cannot substitute unsupported opcodes.
        result.legalizationRan = true;
        result.legalization = legalize(legalized, target);
        if (!result.legalization.ok) {
            result.problems = result.legalization.problems;
            return result;
        }
        RegisterUsage usage = inspectTranslationBlock(legalized);

        std::vector<std::vector<InstructionMatch>> matches;
        matches.reserve(legalized.blocks().size());
        for (const IRBasicBlock& block : legalized.blocks()) {
            auto& blockMatches = matches.emplace_back();
            for (size_t index = 0; index < block.instructions().size(); ++index) {
                InstructionMatch match = matchInstruction(block.instructions()[index], target);
                if (!match.matched())
                    result.problems.push_back(instructionContext(block, index) + match.problem);
                blockMatches.push_back(std::move(match));
            }
        }
        if (!result.problems.empty())
            return result;

        InstructionEmitter emitter(legalized, options, std::move(usage));
        for (size_t blockIndex = 0; blockIndex < legalized.blocks().size(); ++blockIndex) {
            const IRBasicBlock& block = legalized.blocks()[blockIndex];
            emitter.beginBlock(block);
            for (size_t index = 0; index < block.instructions().size(); ++index) {
                context = instructionContext(block, index);
                const IRInst& inst = block.instructions()[index];
                if (index + 1 < block.instructions().size() &&
                    emitter.canFuseBranch(inst, block.instructions()[index + 1])) {
                    emitter.emitCompareBranch(inst, block.instructions()[index + 1]);
                    ++result.fusedBranches;
                    result.matchedInstructions += 2;
                    ++index; // The branch has been consumed with its comparison.
                } else {
                    emitter.emitInstruction(inst, matches[blockIndex][index]);
                    ++result.matchedInstructions;
                }
            }
        }
        result.function = emitter.finish(); // Publish only a complete result.
        result.ok = true;
    } catch (const std::exception& error) {
        result.problems.push_back(context + error.what());
        // All code was local to the emitter; no partially selected machine output
        // escapes after missing symbols, policy failures, or register overflow.
    }
    return result;
}

} // namespace XTOR_RV
