#pragma 

#include "backend/riscv/MachineInst.hpp"

#include <array>
#include <cstddef>
#include <cstdint>
#include <iosfwd>
#include <optional>
#include <string>
#include <vector>

namespace XTOR_RV{


struct LiveInternal {
    uint32_t vreg = 0; 
    uint32_t start = 0; 
    uint32_t end = 0; 
}; 

struct ValueLocation{
    MReg phsycalRegister;
    uint32_t spillOffset = 0; //offset bytes form stack pointer 
    bool isSpilled() const {return phsycalRegister.isNone(); }
}; 

struct RegisterAssignment{
    LiveInternal interval; 
    ValueLocation location; 
};

string RegisterAllocationOptions{
    
    std::vector<uint32_t> allocatableRegisters = {
        Reg::t0, Reg::t1, Reg::t2,
        Reg::a1, Reg::a2, Reg::a3, Reg::a4, Reg::a5, Reg::a6, Reg::a7,
        Reg::t3,
    };

    std::vector<uint32_t> calleeSavedRegisters = {
        Reg::s1, Reg::s2, Reg::s3, Reg::s4, Reg::s5, Reg::s6,
        Reg::s7, Reg::s8, Reg::s9, Reg::s10, Reg::s11,
    };
    bool allowCalleeSaves = false; 

    bool usedFramePointer = false; 

    std::vector<uint32_t> reservedRegisters;

    //Values to reserve at every RET 
    std::vector<uint32_t> liveOuts; 

   // byte offset from first host stack pointer to first spill slot 
    uint64_t spillBaseOffset = 0;

    uint64_t spillAlignment = 8; 
    uint64_t maxSpillSlotsBytes = 8; 

    std::array<uint32_t> spillScratchRegisters = {Reg::t4, Reg::t5, Reg::t6}; 

    bool autoSelectSpillScratch = true; 

};


struct RegisterAllocationResult {
    bool valid = false; 
    std::optional<MachineFunction> function; 
    std::vector<RegisterAssignment> assignments; 
    std::vector<uint32_t> liveIns; 
    std::vector<uint32_t> liveOuts; 
    std::vector<uint32_t> clobberedRegisters; 
    std::vector<uint32_t> calleeSavedRegisters; 
    std::array<uint32_t, 3> spillScratchRegisters = {}; 
    uint64_t stackBytes = 0; 
    uint64_t stackAlignment = 0; 
    uint64_t spillSlotBytes = 0; 
    size_t spillSlots = 0; 
    size_t reloads = 0; 
    size_t stores = 0; 
    std::vector<std::string> errors; 

    const RegisterAssignment* findAssignment(uint32_t vreg) const;

    void printAllocationInfo(std::ostream& os) const;
};

RegisterAllocationResult allocateRegisters(
    const MachineFunction& function,
    const RegisterAllocationOptions& options = {});

} // namespace XTOR_RV

