### Rating scale

- **Missing (0)**: not present or not implemented.
- **Weak (1)**: several significant improvements needed.
- **Moderate (2)**: adequate, can be improved.
- **Satisfactory (3)**: above average, minor improvements.
- **Strong (4)**: exceptional, only small improvements possible.

Rating logic:

- ANY "Weak" criterion holds: **Weak**.
- NO "Weak" criterion holds, and SOME "Moderate" requirement is unmet: **Moderate**.
- ALL "Moderate" requirements met, and SOME "Satisfactory" ones: **Satisfactory**.
- ALL "Satisfactory" requirements met, plus exceptional practices: **Strong**.

Rate every one of the nine categories. A category that looks as if it does not apply still needs the search that shows it: transaction ordering reaches beyond trading (governance, token sales, games), and low-level manipulation covers external calls and `delegatecall` as well as assembly. Every rating needs evidence: a `path:line` reference, or a named document or file. A process that cannot be seen in the repository (monitoring, incident response, key custody) is a gap to record, not a pass.

### 1. Arithmetic

**Focus**: overflow protection, precision handling, formula specification, edge case testing.

**Look at**:
- Overflow protection mechanisms (Solidity 0.8 checked arithmetic, checked-math libraries)
- Unchecked arithmetic blocks and their documentation
- Division and rounding operations
- Arithmetic in critical functions (balances, rewards, fees)
- Test coverage for arithmetic edge cases
- Arithmetic specification documents

**WEAK if**:
- No overflow protection without justification
- Unchecked arithmetic not documented
- No arithmetic specification OR the specification does not match the code
- No testing strategy for arithmetic
- Critical edge cases not tested

**MODERATE requires**:
- All weak criteria resolved
- Unchecked arithmetic minimal, justified, documented
- Overflow and underflow risks documented and tested
- Explicit rounding for precision loss
- Automated testing (fuzzing or formal methods)
- Stateless arithmetic functions
- Bounded parameters with explained ranges

**SATISFACTORY requires**:
- All moderate criteria met
- Precision loss analyzed against a ground truth
- All trapping operations identified
- Arithmetic specification matches the code one-to-one
- Automated testing covers all operations in CI

### 2. Auditing

**Focus**: events, monitoring systems, incident response.

**Look at**:
- Event definitions and emission patterns
- Events for critical operations (transfers, access changes, parameter updates)
- Event naming consistency
- Critical functions without events

**Not visible in code; look for documentation of**: off-chain monitoring infrastructure, a documented monitoring plan, an incident response plan and whether it is tested.

**WEAK if**:
- No event strategy
- Events missing for critical updates
- No consistent event guidelines
- Same events reused for different purposes

**MODERATE requires**:
- All weak criteria resolved
- Events for all critical functions
- Off-chain monitoring logs events
- Monitoring plan documented
- Event documentation (purpose, usage, assumptions)
- Log review process documented
- Incident response plan exists

**SATISFACTORY requires**:
- All moderate criteria met
- Monitoring triggers alerts on unexpected behavior
- Defined roles for incident detection
- Incident response plan regularly tested

### 3. Authentication / access controls

**Focus**: privilege management, role separation, access patterns.

**Look at**:
- Access control modifiers and functions
- Role definitions and separation
- Admin and owner patterns
- Privileged function implementations
- Test coverage for access controls

**Not visible in code; look for documentation of**: who the privileged actors are (externally owned account, multisig, governance), the roles and their privileges, key compromise scenarios.

**WEAK if**:
- Access controls unclear or inconsistent
- Single address controls the system without safeguards
- Missing access controls on privileged functions
- No role differentiation
- All privileges on one address

**MODERATE requires**:
- All weak criteria resolved
- All privileged functions have access control
- Least privilege principle followed
- Non-overlapping role privileges
- Clear actor and privilege documentation
- Tests cover all privileges
- Roles can be revoked
- Two-step processes for externally owned account operations

**SATISFACTORY requires**:
- All moderate criteria met
- All actors well documented
- Implementation matches specification
- Privileged actors not externally owned accounts
- Key leakage does not compromise the system
- Tested against known attack vectors

### 4. Complexity management

**Focus**: code clarity, function scope, avoiding unnecessary complexity.

**Look at**:
- Function length and nesting depth
- Cyclomatic complexity
- Code duplication
- Inheritance hierarchies
- Naming conventions
- Function clarity

**Not visible in code; look for documentation of**: the complex parts, the naming convention, complexity measurements.

**WEAK if**:
- Unnecessary complexity hinders review
- Functions overuse nested operations
- Functions have unclear scope
- Unnecessary code duplication
- Complex inheritance tree

**MODERATE requires**:
- All weak criteria resolved
- Complex parts identified, minimized
- High complexity (11 or more) justified
- Critical functions well-scoped
- Minimal, justified redundancy
- Clear inputs with validation
- Documented naming convention
- Types not misused

**SATISFACTORY requires**:
- All moderate criteria met
- Minimal unnecessary complexity
- Necessary complexity documented
- Clear function purposes
- Straightforward to test
- No redundant behavior

### 5. Decentralization

**Focus**: centralization risks, upgrade control, user opt-out.

**Look at**:
- Upgrade mechanisms (proxies, governance)
- Owner and admin control scope
- Timelock and multisig patterns
- User opt-out mechanisms

**Not visible in code; look for documentation of**: the upgrade mechanism and who controls it, user opt-out and exit paths, centralization risks.

**WEAK if**:
- Centralization points not visible to users
- Critical functions upgradable by a single entity without opt-out
- Single entity controls user funds
- All decisions by a single entity
- Parameters changeable anytime by a single entity
- Centralized permission required

**MODERATE requires**:
- All weak criteria resolved
- Centralization risks identified, justified, documented
- User opt-out or exit path documented
- Upgradeability only for non-critical features
- Privileged actors cannot unilaterally move or trap funds
- All privileges documented

**SATISFACTORY requires**:
- All moderate criteria met
- Clear decentralization path justified
- On-chain voting risks addressed OR no centralization
- Deployment risks documented
- External interaction risks documented
- Critical parameters immutable OR users can exit

### 6. Documentation

**Focus**: specifications, architecture, user stories, inline comments.

**Look at**:
- README, specification, architecture documents
- Inline code comments (NatSpec and the like)
- User stories
- Glossaries
- Documentation completeness and accuracy

**WEAK if**:
- Minimal or incomplete or outdated documentation
- Only a high-level description
- Code comments do not match the documents
- Not publicly available (for public codebases)
- Unexplained artificial terms

**MODERATE requires**:
- All weak criteria resolved
- Clear, unambiguous writing
- Glossary for business terms
- Architecture diagrams
- User stories included
- Core and critical components identified
- Documents sufficient to understand behavior
- All critical functions and blocks documented
- Known risks and limitations documented

**SATISFACTORY requires**:
- All moderate criteria met
- User stories cover all operations
- Detailed behavior descriptions
- Implementation matches specification (deviations justified)
- Invariants clearly defined
- Consistent naming conventions
- Documentation for end users AND developers

### 7. Transaction ordering risks

**Focus**: MEV, front-running, sandwich attacks.

**Look at**:
- MEV-vulnerable patterns (AMM swaps, arbitrage, large trades)
- Front-running protections
- Slippage and deadline checks
- Oracle implementations

**Not visible in code; look for documentation of**: identified ordering risks, known MEV opportunities, mitigation strategies, testing for ordering attacks.

**WEAK if**:
- Ordering risks not identified or documented
- Protocols or assets at risk from unexpected ordering
- Relies on unjustified MEV prevention constraints
- Unproven assumptions about MEV extractors

**MODERATE requires**:
- All weak criteria resolved
- User operation ordering risks limited, justified, documented
- MEV mitigations in place (delays, slippage checks)
- Testing emphasizes ordering risks
- Tamper-resistant oracles used

**SATISFACTORY requires**:
- All moderate criteria met
- All ordering risks documented and justified
- Known risks highlighted in documents and tests, visible to users
- Documentation centralizes MEV opportunities
- Privileged operation ordering risks limited, justified
- Tests highlight ordering risks

### 8. Low-level manipulation

**Focus**: assembly, unsafe code, low-level operations.

**Look at**:
- Assembly blocks
- Unsafe code sections
- Low-level calls
- Bitwise operations
- Justification and documentation

**Not visible in code; look for documentation of**: why assembly is used where it is, a high-level reference implementation, how it is tested.

**WEAK if**:
- Unjustified low-level manipulations
- Assembly or low-level code not justified, could be high-level

**MODERATE requires**:
- All weak criteria resolved
- Assembly use limited and justified
- Inline comments for each operation
- No re-implementation of established libraries without justification
- High-level reference for complex assembly

**SATISFACTORY requires**:
- All moderate criteria met
- Thorough documentation, justification and testing
- Validated with automated testing against a reference
- Differential fuzzing compares implementations
- Compiler optimization risks identified

### 9. Testing and verification

**Focus**: coverage, testing techniques, CI/CD.

**Look at**:
- Test file count and organization
- Test coverage reports
- CI/CD configuration
- Advanced testing (fuzzing, formal verification)
- Test quality and isolation

**Not visible in code; look for documentation of**: the coverage percentage, whether all tests pass, the testing techniques used, whether tests are easy to run.

**WEAK if**:
- Limited testing, only happy paths
- Common use cases not tested
- Tests fail
- Tests cannot be run out of the box

**MODERATE requires**:
- All weak criteria resolved
- Most functions and use cases tested
- All tests pass
- Coverage reports available
- Automated testing for critical components
- Tests in CI/CD
- Integration tests (if applicable)
- Test code follows best practices

**SATISFACTORY requires**:
- All moderate criteria met
- 100% reachable branch and statement coverage
- End-to-end testing covers all entry points
- Isolated test cases (no dependencies)
- Mutation testing used
