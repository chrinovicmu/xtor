#include "runtime/Translator.hpp"
#include "runtime/ElfTypes.hpp"


#include <algorithm>
#include <deque>
#include <iomanip>
#include <ostream>
#include <unordered_set>


namespace Runtime {

using XTOR_IR::ExitKind; 
using XTOR_IR::TranslationBlock;

Translator::Translator(const GuestProcess& process, XTOR_IR::IRProgram symbols)
    : m_process(process), m_symbols(std::move(symbols)){

    m_limits.pageSize = Elf::GUEST_PAGE_SIZE; 
    m_limits.stopAtPageBoundary = true; 
}
    
}
