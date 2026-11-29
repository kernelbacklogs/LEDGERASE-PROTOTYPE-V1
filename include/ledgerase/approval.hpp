#pragma once

#include "ledgerase/database.hpp"
#include "ledgerase/erasure.hpp"
#include "ledgerase/evidence.hpp"
#include "ledgerase/types.hpp"

#include <string>
#include <vector>

namespace ledgerase {

// Computes the final, verified operation status. Only this system may produce
// a decision that recordApproval() will commit as SUCCESS or PARTIAL_SUCCESS.
class OutcomeApprovalVerifier {
public:
    struct Context {
        bool coreOperationCompleted = false;
        bool coreOutcomeVerified = false;
        bool evidenceWritten = false;
        bool evidenceHashVerified = false;
        bool chainValid = false;
        bool targetIdentityConfirmed = false;
        bool criticalSafetyPassed = true;
        bool interrupted = false;
        // Checks/guards that were forced, bypassed, or degraded. Each entry
        // becomes a forced check in the decision and can downgrade SUCCESS to
        // PARTIAL_SUCCESS when the core outcome is verified.
        std::vector<ApprovalCheckResult> bypassedOrDegradedChecks;
        std::string failureReason;
        std::string failurePhase;
    };

    static ApprovalDecision decide(const Context& ctx);

    static ApprovalDecision forSanitize(const EvidenceBundle& bundle,
                                        bool coreOperationCompleted,
                                        bool evidenceWritten,
                                        bool evidenceHashVerified,
                                        const std::vector<ApprovalCheckResult>& extraChecks = {});

    static ApprovalDecision forErase(const EraseEvidenceBundle& bundle,
                                     bool coreOperationCompleted,
                                     bool evidenceWritten,
                                     bool evidenceHashVerified,
                                     const std::vector<ApprovalCheckResult>& extraChecks = {});

    static ApprovalDecision forCarve(const CarveEvidenceBundle& bundle,
                                     bool coreOperationCompleted,
                                     bool evidenceWritten,
                                     bool evidenceHashVerified,
                                     const std::vector<ApprovalCheckResult>& extraChecks = {});
};

} // namespace ledgerase
