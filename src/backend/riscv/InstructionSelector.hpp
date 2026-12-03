#include "backend/riscv/Legalize.hpp"
#include "backend/riscv/MachineInst.hpp"

#include <optional>
#include <string>
#include <unordered_map>
#include <vector>


enum class InstructionPattern {
    None,
    Move,
    BinaryImmediate,
    BinaryRegister,
    Negate,
    BitwiseNot,
    IntegerCompare,
    Cast,
    Load,
    Store,
    Jump,
    ConditionalBranch,
    Return,
    Select,
    Nop,
};

// Read-only match information, usable by debugging tools without emitting
// code or calling expansion hooks. None + a Legal decision means selection
// lacks a pattern (or the instruction is malformed), not a missing CPU feature.
struct InstructionMatch {
    InstructionPattern pattern = InstructionPattern::None;
    LegalizeDecision legalization;
    std::optional<RvOpcode> opcode; 
    bool swapOperands = false;     
    int64_t immediate = 0;         
    std::string problem;           

    bool matched() const { return pattern != InstructionPattern::None; }
};

struct SelectionOptions {
    // All current IR pointers used by LOAD/STORE are GUEST addresses. Supply
    // GuestMemory::hostOffset(), explicitly including zero for identity maps.
    // Absence rejects memory operations instead of guessing a host mapping.
    std::optional<uint64_t> guestMemoryOffset;

    // Bind GlobalRef names to guest addresses before selecting them. These
    // are data/address constants, not host helper addresses for IR CALL.
    std::unordered_map<std::string, uint64_t> symbolAddresses;

    // The base ISA does not promise that misaligned accesses work in every
    // execution environment. Enable only when that environment handles them.
    // Otherwise MemFlags AND the mapping offset must prove natural alignment.
    // We do not split accesses: doing so would change volatile/fault behavior.
    bool allowUnalignedMemory = false;
};

struct SelectionResult {
    bool ok = false;
    bool legalizationRan = false; 
    LegalizeResult legalization; 
    std::optional<MachineFunction> function; 
    std::vector<std::string> problems;      
    size_t matchedInstructions = 0;         // IR instructions covered by patterns.
    size_t fusedBranches = 0;               // Adjacent ICMP + CJMP pairs combined.
};

SelectionResult selectInstructions(const XTOR_IR::TranslationBlock& tb,
                                   const RvTarget& target,
                                   const SelectionOptions& options = {});``

} // namespace XTOR_RV

