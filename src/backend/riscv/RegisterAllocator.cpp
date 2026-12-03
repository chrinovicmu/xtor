#include "backend/riscv/RegisterAllocator.hpp"
#include "backend/riscv/Stack.hpp"

#include <algorithm>
#include <limits>
#include <map>
#include <ostream>
#include <set>
#include <sstream>
#include <stdexcept>
#include <utility>

namespace XTOR_RV {
namespace {

using RegisterSet = std::set<uint32_t>;

struct RegisterOperandUsage {
    bool definesRd;
    bool readsRs1;
    bool readsRs2;
};

RegisterOperandUsage getRegisterOperandUsage(RvOpcode op) {
    switch (formatOf(op)) {
        case RvFormat::R: return {true, true, true};
        case RvFormat::I: case RvFormat::ILoad: return {true, true, false};
        case RvFormat::S: case RvFormat::B: return {false, true, true};
        case RvFormat::U: case RvFormat::J: return {true, false, false};
        case RvFormat::None: return {false, false, false};
    }
    throw std::logic_error("unhandled machine instruction format");
}

struct InstructionLiveness {
    size_t blockIndex = 0; // Index of the original MachineBlock.
    size_t instructionIndex = 0; // Index inside that block, for diagnostics/rewrite.
    RegisterSet uses; // Virtual inputs read at the instruction's read position.
    RegisterSet definitions; // Virtual output written at its definition position.
    RegisterSet liveIn; // Values needed immediately before this instruction.
    RegisterSet liveOut; // Values needed immediately after this instruction.
    std::vector<size_t> successors; // Flattened instruction indices, not byte PCs.
    bool isReturn = false; // Canonical JALR zero,ra,0 returns to the TB owner.
};

struct LivenessInfo {
    std::vector<InstructionLiveness> instructions;
    RegisterSet fixedPhysicalRegisters; // Fixed physical operands may not be reused.
    RegisterSet virtualRegisterIds; // Sparse IDs: never allocate by maxVirtReg.
    RegisterSet exitLiveOuts; // Guest state plus explicitly requested live-outs.
};

bool isTbReservedRegister(uint32_t reg) {
    return reg < Reg::t0 || reg == Reg::a0;
}

bool canUseAsSpillScratch(uint32_t reg) {
    return (reg >= Reg::t0 && reg <= Reg::t2) ||
           (reg >= Reg::a1 && reg <= Reg::a7) ||
           (reg >= Reg::t3 && reg <= Reg::t6);
}

bool isCalleeSavedRegister(uint32_t reg) {
    return reg == Reg::s0 || reg == Reg::s1 ||
           (reg >= Reg::s2 && reg <= Reg::s11);
}

std::string formatInstructionLocation(const MachineBlock& block, size_t index) {
    std::ostringstream text;
    text << block.label << '[' << index << "] at guest 0x" << std::hex
         << block.insts[index].sourceAddr << ": ";
    return text.str();
}

// Validate both present and unused fields. An unexpected virtual operand in
// an unused field must not silently survive the supposedly allocated output.
void validateRegisterOperand(MReg reg, bool used, const char* field) {
    if (!used) {
        if (!reg.isNone())
            throw std::runtime_error(std::string("unexpected operand in ") + field);
        return;
    }
    if (!reg.isPhys() && !reg.isVirt())
        throw std::runtime_error(std::string("missing or invalid register in ") + field);
    if (reg.isPhys() && reg.num >= Reg::kCount)
        throw std::runtime_error(std::string("physical register out of range in ") + field);
}

void validateMachineInstruction(const MachineInst& inst) {
    const RegisterOperandUsage access = getRegisterOperandUsage(inst.op);
    validateRegisterOperand(inst.rd, access.definesRd, "rd");
    validateRegisterOperand(inst.rs1, access.readsRs1, "rs1");
    validateRegisterOperand(inst.rs2, access.readsRs2, "rs2");

    if (inst.rd.isPhys() &&
        (inst.rd.num == Reg::sp || inst.rd.num == Reg::gp || inst.rd.num == Reg::tp))
        throw std::runtime_error("body must not write host sp, gp, or tp");

    const RvFormat format = formatOf(inst.op);
    if (format == RvFormat::None)
        throw std::runtime_error("system instructions need an explicit clobber/exit contract");
    if (format == RvFormat::J && inst.rd != MReg::phys(Reg::zero))
        throw std::runtime_error("native calls/linking jumps are not supported by the leaf-TB allocator");
    if (inst.op == RvOpcode::JALR &&
        (inst.rd != MReg::phys(Reg::zero) || inst.rs1 != MReg::phys(Reg::ra) || inst.imm != 0))
        throw std::runtime_error("indirect transfer must be the TB exit JALR zero,ra,0");
    if (format != RvFormat::B && format != RvFormat::J && !inst.label.empty())
        throw std::runtime_error("unexpected label on a non-branch instruction");

    switch (format) {
        case RvFormat::I: (void)mkI(inst.op, inst.rd, inst.rs1, inst.imm); break;
        case RvFormat::ILoad: (void)mkLoad(inst.op, inst.rd, inst.rs1, inst.imm); break;
        case RvFormat::S: (void)mkStore(inst.op, inst.rs2, inst.rs1, inst.imm); break;
        case RvFormat::U: (void)mkU(inst.op, inst.rd, inst.imm); break;
        default: break; // Other supported formats carry no immediate to validate.
    }
}

// Flatten the input without changing block order, then connect every actual
// transfer. The order gives interval positions; successors give EXECUTION
// order. These are different in the presence of branches and backedges.
LivenessInfo buildInstructionGraph(const MachineFunction& function,
                                   const RegisterAllocationOptions& options) {
    if (function.blocks.empty())
        throw std::runtime_error("register allocation requires a machine body");
    LivenessInfo liveness;
    std::map<std::string, size_t> blockEntries;
    size_t returnCount = 0;
    for (size_t blockIndex = 0; blockIndex < function.blocks.size(); ++blockIndex) {
        const MachineBlock& block = function.blocks[blockIndex];
        if (block.label.empty() || !blockEntries.emplace(block.label, liveness.instructions.size()).second)
            throw std::runtime_error("empty or duplicate machine-block label: " + block.label);
        if (block.insts.empty())
            throw std::runtime_error("empty machine block: " + block.label);

        for (size_t index = 0; index < block.insts.size(); ++index) {
            const MachineInst& inst = block.insts[index];
            try {
                validateMachineInstruction(inst);
                // Two positions plus an exclusive endpoint must fit uint64_t.
                if (liveness.instructions.size() >= (UINT64_MAX - 2) / 2)
                    throw std::runtime_error("too many machine instructions for interval positions");
                InstructionLiveness instructionInfo;
                instructionInfo.blockIndex = blockIndex;
                instructionInfo.instructionIndex = index;
                instructionInfo.isReturn = inst.op == RvOpcode::JALR;
                returnCount += instructionInfo.isReturn ? 1 : 0;
                const RegisterOperandUsage access = getRegisterOperandUsage(inst.op);
                const auto recordRegisterAccess = [&](MReg reg, bool isDefinition) {
                    if (reg.isPhys()) {
                        liveness.fixedPhysicalRegisters.insert(reg.num);
                    } else if (reg.isVirt()) {
                        liveness.virtualRegisterIds.insert(reg.num);
                        (isDefinition ? instructionInfo.definitions : instructionInfo.uses).insert(reg.num);
                    }
                };
                // Reading before writing matters for non-SSA instructions
                // such as v20 = add v20,v21. Sets retain both access roles.
                if (access.readsRs1) recordRegisterAccess(inst.rs1, false);
                if (access.readsRs2) recordRegisterAccess(inst.rs2, false);
                if (access.definesRd) recordRegisterAccess(inst.rd, true);
                liveness.instructions.push_back(std::move(instructionInfo));
            } catch (const std::exception& error) {
                throw std::runtime_error(formatInstructionLocation(block, index) + error.what());
            }
        }
    }
    if (returnCount == 0)
        throw std::runtime_error("machine body has no canonical TB return");

    for (size_t index = 0; index < liveness.instructions.size(); ++index) {
        InstructionLiveness& instructionInfo = liveness.instructions[index];
        const MachineBlock& block = function.blocks[instructionInfo.blockIndex];
        const MachineInst& inst = block.insts[instructionInfo.instructionIndex];
        const RvFormat format = formatOf(inst.op);
        if (format == RvFormat::B || format == RvFormat::J) {
            const auto target = blockEntries.find(inst.label);
            if (target == blockEntries.end())
                throw std::runtime_error(formatInstructionLocation(block, instructionInfo.instructionIndex) +
                                         "unknown branch label: " + inst.label);
            instructionInfo.successors.push_back(target->second);
        }
        // A conditional branch also has its not-taken edge. Ordinary code
        // falls through, possibly into the next machine block. JAL and RET do
        // not. No byte displacement or layout assumption is needed here.
        if (!instructionInfo.isReturn && format != RvFormat::J) {
            if (index + 1 == liveness.instructions.size())
                throw std::runtime_error(formatInstructionLocation(block, instructionInfo.instructionIndex) +
                                         "control flow falls out of the machine body");
            instructionInfo.successors.push_back(index + 1);
        }
    }

    // Guest writes are observable even if no explicit instruction reads them.
    // Seeding every return with their IDs also preserves the OLD value along
    // paths that bypass a conditional guest-register assignment.
    liveness.exitLiveOuts.insert(options.liveOuts.begin(), options.liveOuts.end());
    for (uint32_t id : liveness.virtualRegisterIds)
        if (id < 20) liveness.exitLiveOuts.insert(id);
    return liveness;
}

void computeLiveness(LivenessInfo& liveness) {
    bool changed;
    do {
        changed = false;
        for (size_t index = liveness.instructions.size(); index-- > 0;) {
            InstructionLiveness& instructionInfo = liveness.instructions[index];
            RegisterSet liveOut = instructionInfo.isReturn ? liveness.exitLiveOuts : RegisterSet{};
            for (size_t successor : instructionInfo.successors) {
                const RegisterSet& next = liveness.instructions[successor].liveIn;
                liveOut.insert(next.begin(), next.end());
            }
            RegisterSet liveIn = instructionInfo.uses;
            for (uint32_t id : liveOut)
                if (!instructionInfo.definitions.contains(id)) liveIn.insert(id);
            if (liveIn != instructionInfo.liveIn || liveOut != instructionInfo.liveOut) {
                instructionInfo.liveIn = std::move(liveIn);
                instructionInfo.liveOut = std::move(liveOut);
                changed = true;
            }
        }
    } while (changed);
}

std::vector<RegisterAssignment> buildLiveIntervals(const LivenessInfo& liveness) {
    std::map<uint32_t, LiveInterval> intervals;
    const auto extendInterval = [&](uint32_t id, uint64_t start, uint64_t end) {
        auto [it, inserted] = intervals.try_emplace(id, LiveInterval{id, start, end});
        if (!inserted) {
            it->second.start = std::min(it->second.start, start);
            it->second.end = std::max(it->second.end, end);
        }
    };
    for (size_t index = 0; index < liveness.instructions.size(); ++index) {
        const InstructionLiveness& instructionInfo = liveness.instructions[index];
        const uint64_t readPosition = uint64_t{index} * 2;
        const uint64_t writePosition = readPosition + 1;
        for (uint32_t id : instructionInfo.liveIn) extendInterval(id, readPosition, writePosition);
        for (uint32_t id : instructionInfo.uses) extendInterval(id, readPosition, writePosition);
        // Even an unused definition occupies the instruction's write position:
        // allowing it to overwrite another live value would corrupt that value.
        for (uint32_t id : instructionInfo.definitions) extendInterval(id, writePosition, writePosition + 1);
        for (uint32_t id : instructionInfo.liveOut) extendInterval(id, writePosition, writePosition + 1);
    }
    std::vector<RegisterAssignment> assignments;
    assignments.reserve(intervals.size());
    for (const auto& [id, interval] : intervals) {
        (void)id;
        assignments.push_back({interval, {}});
    }
    // The map's ID order is retained for binary-search lookups. The scan uses
    // a separate index vector sorted by start instead of rearranging this one.
    return assignments;
}

// Round a byte count without overflowing the signed offsets accepted by the
// spill-address emitter. The caller has already checked that alignment is a
// positive power of two. Use the same operation for slots and the whole frame.
uint64_t alignSpillBytes(uint64_t bytes, uint64_t alignment) {
    const uint64_t mask = alignment - 1;
    if (bytes > uint64_t{INT64_MAX} - mask)
        throw std::runtime_error("aligned spill frame exceeds the signed address range");
    return (bytes + mask) & ~mask;
}

// The current machine operands hold eight-byte GPR values. A larger alignment
// increases the reserved space per slot, not the width of its LD/SD access.
// Validate even an allocation without spills so invalid options always fail.
uint64_t computeSpillSlotBytes(const RegisterAllocationOptions& options) {
    const uint64_t alignment = options.spillAlignment;
    if (alignment < 8 || alignment > uint64_t{INT64_MAX} || (alignment & (alignment - 1)) != 0)
        throw std::runtime_error("spillAlignment must be a power of two of at least eight bytes in the signed address range");
    if ((options.spillBaseOffset & (alignment - 1)) != 0 || options.spillBaseOffset > uint64_t{INT64_MAX})
        throw std::runtime_error("spillBaseOffset must be aligned to spillAlignment and fit the signed address range");
    const uint64_t slotBytes = alignSpillBytes(8, alignment);
    if (slotBytes > options.maxSpillSlotBytes)
        throw std::runtime_error("aligned GPR spill slot exceeds maxSpillSlotBytes");
    return slotBytes;
}

// Validate the two ABI register groups separately. Keep them separate during
// the scan too: a free caller-saved register should be preferred to one whose
// incoming host value requires saving. Fixed physical operands are excluded
// for the whole TB, and a configured host frame pointer excludes s0.
void buildRegisterPools(const LivenessInfo& liveness,
                        const RegisterAllocationOptions& options,
                        RegisterSet& callerSavedPool, RegisterSet& calleeSavedPool) {
    RegisterSet reservedRegisters;
    for (uint32_t reg : options.reservedRegisters) {
        if (reg >= Reg::kCount)
            throw std::runtime_error("reserved physical register is out of range");
        reservedRegisters.insert(reg);
    }
    if (options.usesFramePointer) reservedRegisters.insert(Reg::s0);

    const auto addRegisters = [&](const std::vector<uint32_t>& requested, bool calleeSaved,
                                  RegisterSet& pool) {
        RegisterSet seen;
        for (uint32_t reg : requested) {
            if (calleeSaved) {
                if (!isCalleeSavedRegister(reg))
                    throw std::runtime_error("callee-saved pool must contain only s0..s11");
            } else if (reg >= Reg::kCount || isTbReservedRegister(reg) || isCalleeSavedRegister(reg)) {
                throw std::runtime_error("caller-saved pool contains a protected or non-caller-saved register");
            }
            if (!seen.insert(reg).second)
                throw std::runtime_error("allocation pool contains a duplicate register");
            // Still validate a disabled callee-saved pool, but do not add any
            // of its registers until the caller explicitly enables allocation.
            if (calleeSaved && !options.allowCalleeSaves) continue;
            if (!reservedRegisters.contains(reg) && !liveness.fixedPhysicalRegisters.contains(reg))
                pool.insert(reg);
        }
    };
    addRegisters(options.allocatableRegisters, false, callerSavedPool);
    addRegisters(options.calleeSavedRegisters, true, calleeSavedPool);
}

// Preserve every usable preference before selecting replacements. Otherwise a
// replacement for t4 could accidentally consume t5, which is the next preferred
// operand register. Replacements come only from the requested caller-saved pool;
// they are then removed so an interval can never share a spill scratch register.
std::array<uint32_t, 3> selectSpillScratchRegisters(
    const LivenessInfo& liveness, const RegisterAllocationOptions& options,
    RegisterSet& callerSavedPool) {
    RegisterSet preferences;
    for (uint32_t reg : options.spillScratchRegisters) {
        if (!canUseAsSpillScratch(reg) || !preferences.insert(reg).second)
            throw std::runtime_error("spill scratch registers must be distinct caller-saved GPRs other than ra/a0");
    }
    const RegisterSet reserved(options.reservedRegisters.begin(), options.reservedRegisters.end());
    std::array<uint32_t, 3> selected = {}; // zero marks a preference needing replacement.
    for (size_t index = 0; index < selected.size(); ++index) {
        const uint32_t reg = options.spillScratchRegisters[index];
        if (reserved.contains(reg) || liveness.fixedPhysicalRegisters.contains(reg)) {
            if (!options.autoSelectSpillScratch)
                throw std::runtime_error(std::string("spill scratch register is already fixed/reserved: ") + regName(reg));
            continue;
        }
        if (!options.autoSelectSpillScratch && callerSavedPool.contains(reg))
            throw std::runtime_error("allocation pool contains a protected spill-scratch register");
        selected[index] = reg;
        callerSavedPool.erase(reg);
    }
    for (uint32_t& reg : selected) {
        if (reg != Reg::zero) continue;
        if (callerSavedPool.empty())
            throw std::runtime_error("not enough available caller-saved registers for spill scratch");
        reg = *callerSavedPool.begin(); // Choose deterministically by register number.
        callerSavedPool.erase(callerSavedPool.begin());
    }
    return selected;
}

// Scan intervals in start order. activeIntervals contains only intervals
// assigned physical registers, sorted by end position. Spilled intervals use
// separate stack slots and do not occupy registers in this set.
// Rewriting happens after the scan, so spilling an interval applies to every
// definition and use of its virtual register, including earlier instructions.
void assignPhysicalRegisters(std::vector<RegisterAssignment>& assignments,
                             RegisterSet callerSavedPool, RegisterSet calleeSavedPool) {
    std::vector<size_t> scanOrder;
    for (size_t index = 0; index < assignments.size(); ++index) scanOrder.push_back(index);
    std::sort(scanOrder.begin(), scanOrder.end(), [&](size_t a, size_t b) {
        const LiveInterval& lhs = assignments[a].interval;
        const LiveInterval& rhs = assignments[b].interval;
        return lhs.start != rhs.start ? lhs.start < rhs.start : lhs.vreg < rhs.vreg;
    });
    std::vector<size_t> activeIntervals;
    const auto sortActiveIntervals = [&] {
        std::sort(activeIntervals.begin(), activeIntervals.end(), [&](size_t a, size_t b) {
            const LiveInterval& lhs = assignments[a].interval;
            const LiveInterval& rhs = assignments[b].interval;
            return lhs.end != rhs.end ? lhs.end < rhs.end : lhs.vreg < rhs.vreg;
        });
    };

    for (size_t currentIndex : scanOrder) {
        RegisterAssignment& currentAssignment = assignments[currentIndex];
        // [a,b) and [b,c) do not overlap. At a read/write boundary, the old
        // instruction inputs have been consumed before its destination writes.
        while (!activeIntervals.empty() &&
               assignments[activeIntervals.front()].interval.end <= currentAssignment.interval.start) {
            const uint32_t reg = assignments[activeIntervals.front()].location.physicalRegister.num;
            // Return the register to its ABI group. Expiration must not merge
            // the pools and lose the preference for cheap caller-saved GPRs.
            (isCalleeSavedRegister(reg) ? calleeSavedPool : callerSavedPool).insert(reg);
            activeIntervals.erase(activeIntervals.begin());
        }
        if (!callerSavedPool.empty() || !calleeSavedPool.empty()) {
            RegisterSet& freePool = callerSavedPool.empty() ? calleeSavedPool : callerSavedPool;
            // Prefer caller-saved registers, then the lowest number in that
            // group. The existing furthest-end spill rule remains unchanged.
            currentAssignment.location.physicalRegister = MReg::phys(*freePool.begin());
            freePool.erase(freePool.begin());
            activeIntervals.push_back(currentIndex);
            sortActiveIntervals();
        } else if (!activeIntervals.empty() &&
                   assignments[activeIntervals.back()].interval.end > currentAssignment.interval.end) {
            // The longest remaining interval occupies a register longer than
            // the new one would. Give its register to the shorter interval.
            RegisterAssignment& spilledAssignment = assignments[activeIntervals.back()];
            currentAssignment.location.physicalRegister = spilledAssignment.location.physicalRegister;
            // Spill this virtual register for its entire live interval.
            spilledAssignment.location.physicalRegister = MReg::none();
            activeIntervals.back() = currentIndex;
            sortActiveIntervals();
        }
        // Otherwise physicalRegister remains None; assignSpillSlots() assigns
        // this virtual register a stack slot.
        // This also handles an intentionally empty allocation pool.
    }
}

// Assign distinct full-width slots after the scan's final spill decisions.
// Slots are not reused yet: one stable slot per ID makes loops, non-SSA writes,
// live-in initialization, and exit collection independent of control-flow path.
void assignSpillSlots(RegisterAllocationResult& result, uint64_t baseOffset) {
    uint64_t offset = baseOffset;
    for (RegisterAssignment& assignment : result.assignments) {
        if (!assignment.location.isSpilled()) continue;
        if (offset > uint64_t{INT64_MAX} - result.spillSlotBytes)
            throw std::runtime_error("spill frame exceeds the signed address range");
        assignment.location.spillOffset = offset;
        // Reserve the padded slot size while loads/stores still transfer eight
        // bytes. The base and stride share spillAlignment, so every slot aligns.
        offset += result.spillSlotBytes;
        ++result.spillSlots;
    }
    if (result.spillSlots != 0)
        result.stackBytes = alignSpillBytes(offset, result.stackAlignment);
}

// Detect direct accesses to the same stack bytes the allocator will own.
// General pointer aliasing remains the owner's responsibility, but a visible
// LD/SD at sp+offset must not silently overlap a newly inserted spill slot.
void checkSpillSlotOverlap(const MachineFunction& function, uint64_t begin, uint64_t bytes) {
    if (bytes == 0) return;
    for (const MachineBlock& block : function.blocks) {
        for (size_t index = 0; index < block.insts.size(); ++index) {
            const MachineInst& inst = block.insts[index];
            const RvFormat format = formatOf(inst.op);
            if ((format != RvFormat::ILoad && format != RvFormat::S) ||
                inst.rs1 != MReg::phys(Reg::sp)) continue;
            int64_t width = 0;
            switch (inst.op) {
                case RvOpcode::LB: case RvOpcode::LBU: case RvOpcode::SB: width = 1; break;
                case RvOpcode::LH: case RvOpcode::LHU: case RvOpcode::SH: width = 2; break;
                case RvOpcode::LW: case RvOpcode::LWU: case RvOpcode::SW: width = 4; break;
                case RvOpcode::LD: case RvOpcode::SD: width = 8; break;
                default: throw std::logic_error("unhandled memory width in spill overlap check");
            }
            // Input memory displacements already fit 12 bits. Spill endpoints
            // were checked against INT64_MAX, so these comparisons cannot wrap.
            if (inst.imm < static_cast<int64_t>(begin + bytes) &&
                inst.imm + width > static_cast<int64_t>(begin))
                throw std::runtime_error(formatInstructionLocation(block, index) +
                                         "original stack access overlaps the spill area; reserve a separate prefix");
        }
    }
}

// Replace virtual operands with their assigned physical registers. For spilled
// operands, insert loads/stores and use scratch registers in the instruction.
// All allocation decisions must be complete before this pass: an interval
// selected for spilling must have stores after its earlier definitions too.
class RegisterOperandRewriter {
public:
    // Use the final selected scratch registers, which can differ from the
    // preferences supplied in the options after fixed-register conflicts.
    explicit RegisterOperandRewriter(RegisterAllocationResult& result)
        : m_result(result) {}

    MachineFunction rewriteInstructions(const MachineFunction& input) {
        MachineFunction output;
        output.name = input.name;
        // A physical-only body no longer has a highest virtual ID. All old
        // block offsets are discarded: inserted spill code changes layout.
        output.maxVirtReg = 0;
        for (const MachineBlock& block : input.blocks) {
            output.blocks.push_back({block.label, {}, 0});
            std::vector<MachineInst>& instructions = output.blocks.back().insts;
            for (const MachineInst& inst : block.insts)
                rewriteInstruction(inst, instructions);
        }
        return output;
    }

private:
    RegisterAllocationResult& m_result;

    // Lookup must succeed for every virtual operand, including dead writes
    // and source-only live-ins. Failure here is an allocator invariant bug.
    const ValueLocation& getValueLocation(uint32_t id) const {
        const RegisterAssignment* assignment = m_result.findAssignment(id);
        if (!assignment)
            throw std::logic_error("virtual register has no allocation: " + std::to_string(id));
        return assignment->location;
    }

    // All inserted instructions inherit the guest origin of the instruction
    // that needed them. Spill accesses are ordinary private host accesses and
    // deliberately do not inherit the guest access's volatileMemory property.
    void appendInstruction(std::vector<MachineInst>& output, MachineInst inst, uint64_t sourceAddr) {
        inst.sourceAddr = sourceAddr;
        output.push_back(std::move(inst));
    }

    // Emit one full-width spill access. Large offsets need their own address
    // scratch register so making the address cannot overwrite either of the
    // two simultaneously reloaded input values, or the result being stored.
    void emitSpillAccess(std::vector<MachineInst>& output, bool isStore, MReg valueRegister,
                         uint64_t spillOffset, uint64_t sourceAddr) {
        MReg base = MReg::phys(Reg::sp);
        int64_t displacement = static_cast<int64_t>(spillOffset);
        if (!fitsImm12(displacement)) {
            base = MReg::phys(m_result.spillScratchRegisters[2]);
            emitLoadImm(output, base, displacement, sourceAddr);
            appendInstruction(output, mkR(RvOpcode::ADD, base, MReg::phys(Reg::sp), base), sourceAddr);
            displacement = 0;
        }
        if (isStore) {
            appendInstruction(output, mkStore(RvOpcode::SD, valueRegister, base, displacement), sourceAddr);
            ++m_result.stores;
        } else {
            appendInstruction(output, mkLoad(RvOpcode::LD, valueRegister, base, displacement), sourceAddr);
            ++m_result.reloads;
        }
    }

    // A single instruction can mention one spilled ID twice. Cache that
    // instruction's reloads so ADD v,v uses one scratch register and one LD.
    // The cache is reset for every instruction; a previous instruction may
    // have changed the stack slot or overwritten its temporary scratch register.
    MReg rewriteSourceOperand(MReg operand, std::vector<MachineInst>& output,
                              std::vector<std::pair<uint32_t, MReg>>& reloadedSources,
                              uint64_t sourceAddr) {
        if (!operand.isVirt()) return operand; // Fixed and unused fields stay fixed.
        const ValueLocation& valueLocation = getValueLocation(operand.num);
        if (!valueLocation.isSpilled()) return valueLocation.physicalRegister;
        for (const auto& [id, reg] : reloadedSources)
            if (id == operand.num) return reg;
        if (reloadedSources.size() >= 2)
            throw std::logic_error("machine instruction needs more than two spill input registers");
        const MReg scratch = MReg::phys(m_result.spillScratchRegisters[reloadedSources.size()]);
        emitSpillAccess(output, false, scratch, valueLocation.spillOffset, sourceAddr);
        reloadedSources.emplace_back(operand.num, scratch);
        return scratch;
    }

    void rewriteInstruction(const MachineInst& original, std::vector<MachineInst>& output) {
        MachineInst inst = original; // Preserve opcode, label, immediate and guest metadata.
        std::vector<std::pair<uint32_t, MReg>> reloadedSources;
        // Resolve BOTH inputs before choosing the output scratch register.
        // RISC-V reads operands before writing rd, so rd may then reuse one.
        inst.rs1 = rewriteSourceOperand(original.rs1, output, reloadedSources, original.sourceAddr);
        inst.rs2 = rewriteSourceOperand(original.rs2, output, reloadedSources, original.sourceAddr);
        const ValueLocation* spilledDestination = nullptr;
        if (original.rd.isVirt()) {
            const ValueLocation& valueLocation = getValueLocation(original.rd.num);
            if (!valueLocation.isSpilled()) {
                inst.rd = valueLocation.physicalRegister;
            } else {
                spilledDestination = &valueLocation;
                inst.rd = MReg::phys(m_result.spillScratchRegisters[0]);
                // When rd is also an input, reuse that input's reload register.
                // This is optional for the ISA, but avoids needless shuffling.
                for (const auto& [id, reg] : reloadedSources)
                    if (id == original.rd.num) inst.rd = reg;
            }
        }
        output.push_back(inst); // The original guest memory access retains volatility.
        if (spilledDestination)
            emitSpillAccess(output, true, inst.rd, spilledDestination->spillOffset, original.sourceAddr);
    }
};

// Record written registers and callee-saved preservation requirements. Callee-saved
// registers allocated to live-ins also need preservation: initializing them
// before entry would overwrite the host caller's values even if the body only
// reads them. Explicit fixed s-register writes need preservation as well.
void collectPhysicalRegisterUsage(const MachineFunction& function, RegisterAllocationResult& result) {
    RegisterSet writtenRegisters;
    RegisterSet preservedRegisters;
    for (const RegisterAssignment& assignment : result.assignments)
        if (!assignment.location.isSpilled() && isCalleeSavedRegister(assignment.location.physicalRegister.num))
            preservedRegisters.insert(assignment.location.physicalRegister.num);
    for (const MachineBlock& block : function.blocks) {
        for (const MachineInst& inst : block.insts) {
            if (getRegisterOperandUsage(inst.op).definesRd && inst.rd.num != Reg::zero) {
                writtenRegisters.insert(inst.rd.num);
                if (isCalleeSavedRegister(inst.rd.num)) preservedRegisters.insert(inst.rd.num);
            }
        }
    }
    result.clobberedRegisters.assign(writtenRegisters.begin(), writtenRegisters.end());
    result.calleeSavedRegisters.assign(preservedRegisters.begin(), preservedRegisters.end());
}

} // namespace

const RegisterAssignment* RegisterAllocationResult::findAssignment(uint32_t vreg) const {
    const auto found = std::lower_bound(assignments.begin(), assignments.end(), vreg,
        [](const RegisterAssignment& assignment, uint32_t id) { return assignment.interval.vreg < id; });
    return found != assignments.end() && found->interval.vreg == vreg ? &*found : nullptr;
}

void RegisterAllocationResult::printAllocationInfo(std::ostream& os) const {
    // Use a private stream so hexadecimal output chosen by a caller cannot
    // change the meaning of interval positions and byte offsets in this info.
    std::ostringstream text;
    text << "regalloc: " << (ok ? "success" : "failed") << ", " << assignments.size()
         << " virtual registers, " << spillSlots << " spill slots, " << stackBytes << " stack bytes\n"
         << "  inserted reloads: " << reloads << ", stores: " << stores << '\n';
    if (ok) {
        text << "  stack alignment: " << stackAlignment << ", slot bytes: " << spillSlotBytes
             << "\n  spill scratch:";
        for (uint32_t reg : spillScratchRegisters) text << ' ' << regName(reg);
        text << '\n';
    }
    for (const RegisterAssignment& assignment : assignments) {
        text << "  %v" << assignment.interval.vreg << " [" << assignment.interval.start
             << ',' << assignment.interval.end << ") -> ";
        if (assignment.location.isSpilled())
            text << "stack[sp+" << assignment.location.spillOffset << ']';
        else
            text << assignment.location.physicalRegister.toString();
        text << '\n';
    }
    const auto printIds = [&](const char* label, const std::vector<uint32_t>& ids, bool physical) {
        text << "  " << label << ':';
        for (uint32_t id : ids)
            text << ' ' << (physical ? MReg::phys(id) : MReg::virt(id)).toString();
        text << '\n';
    };
    printIds("live-ins", liveIns, false);
    printIds("live-outs", liveOuts, false);
    printIds("callee-saved registers to preserve", calleeSavedRegisters, true);
    for (const std::string& problem : problems) text << "  " << problem << '\n';
    os << text.str();
}

RegisterAllocationResult allocateRegisters(const MachineFunction& function,
                                          const RegisterAllocationOptions& options) {
    try {
        // Work on liveness and output owned by this call. No input mutation
        // occurs, and any exception discards all incomplete assignments/code.
        LivenessInfo liveness = buildInstructionGraph(function, options);
        RegisterAllocationResult result;
        result.spillSlotBytes = computeSpillSlotBytes(options);
        result.stackAlignment = std::max(kStackAlignment, options.spillAlignment);
        RegisterSet callerSavedPool;
        RegisterSet calleeSavedPool;
        buildRegisterPools(liveness, options, callerSavedPool, calleeSavedPool);
        result.spillScratchRegisters = selectSpillScratchRegisters(liveness, options, callerSavedPool);
        computeLiveness(liveness);
        result.assignments = buildLiveIntervals(liveness);
        assignPhysicalRegisters(result.assignments, callerSavedPool, calleeSavedPool);
        assignSpillSlots(result, options.spillBaseOffset);
        // Include slot padding in the private region. assignSpillSlots() has
        // checked every addition, so this multiplication fits the address range.
        checkSpillSlotOverlap(function, options.spillBaseOffset, uint64_t{result.spillSlots} * result.spillSlotBytes);
        result.liveIns.assign(liveness.instructions.front().liveIn.begin(),
                              liveness.instructions.front().liveIn.end());
        result.liveOuts.assign(liveness.exitLiveOuts.begin(), liveness.exitLiveOuts.end());

        RegisterOperandRewriter rewriter(result);
        MachineFunction allocated = rewriter.rewriteInstructions(function);
        collectPhysicalRegisterUsage(allocated, result);
        result.function = std::move(allocated);
        result.ok = true; // Only complete, physical-register output is published.
        return result;
    } catch (const std::exception& error) {
        RegisterAllocationResult failure;
        failure.problems.push_back(function.name + ": " + error.what());
        return failure;
    }
}

} // namespace XTOR_RV
