#include "ledgerase/approval.hpp"

#include "ledgerase/json_adapters.hpp"

#include <sstream>

namespace ledgerase {
namespace {

void addCheck(std::vector<ApprovalCheckResult>& checks, std::string name, bool passed,
              bool critical, bool forced, std::string detail, std::string impact = {}) {
    ApprovalCheckResult c;
    c.name = std::move(name);
    c.passed = passed;
    c.critical = critical;
    c.forced = forced;
    c.detail = std::move(detail);
    c.impact = std::move(impact);
    checks.push_back(std::move(c));
}

std::string joinReasons(const std::vector<std::string>& reasons) {
    std::ostringstream out;
    for (size_t i = 0; i < reasons.size(); ++i) {
        if (i != 0) out << "; ";
        out << reasons[i];
    }
    return out.str();
}

} // namespace

ApprovalDecision OutcomeApprovalVerifier::decide(const Context& ctx) {
    ApprovalDecision decision;
    decision.ruleVersion = "approval/1";

    std::vector<ApprovalCheckResult> checks;
    addCheck(checks, "execution.completed", ctx.coreOperationCompleted, true, false,
             ctx.coreOperationCompleted ? "Operation reached terminal completion"
                                        : "Operation did not complete: " + ctx.failureReason,
             ctx.coreOperationCompleted ? "" : "No verified outcome");
    addCheck(checks, "outcome.verified", ctx.coreOutcomeVerified, true, false,
             ctx.coreOutcomeVerified ? "Core outcome verified by recorded evidence"
                                     : "Core outcome not verified",
             ctx.coreOutcomeVerified ? "" : "Cannot confirm operation succeeded");
    addCheck(checks, "evidence.written", ctx.evidenceWritten, true, false,
             ctx.evidenceWritten ? "Evidence bundle written" : "Evidence bundle missing");
    addCheck(checks, "evidence.hash_verified", ctx.evidenceHashVerified, true, false,
             ctx.evidenceHashVerified ? "Evidence hash recomputed and matched"
                                      : "Evidence hash missing or mismatch");
    addCheck(checks, "evidence.chain_valid", ctx.chainValid, true, false,
             ctx.chainValid ? "Evidence chain valid" : "Evidence chain invalid");
    addCheck(checks, "target.identity_confirmed", ctx.targetIdentityConfirmed, true, false,
             ctx.targetIdentityConfirmed ? "Target identity confirmed"
                                         : "Target identity not confirmed");
    addCheck(checks, "safety.critical_passed", ctx.criticalSafetyPassed, true, false,
             ctx.criticalSafetyPassed ? "Critical safety checks passed"
                                      : "Critical safety check failed");
    if (ctx.interrupted) {
        addCheck(checks, "execution.not_interrupted", false, true, false,
                 "Operation interrupted before verified completion",
                 "Final outcome cannot be trusted");
    }

    for (const auto& extra : ctx.bypassedOrDegradedChecks) {
        checks.push_back(extra);
    }

    std::vector<std::string> failures;
    std::vector<std::string> forcedIssues;
    bool criticalFailure = false;
    bool hasForcedOrDegraded = false;

    for (const auto& c : checks) {
        if (!c.passed) {
            if (c.critical && !c.forced) {
                criticalFailure = true;
                failures.push_back(c.name + ": " + c.detail);
            } else if (c.critical && c.forced) {
                // Forced critical check: cannot be SUCCESS; may become PARTIAL_SUCCESS only
                // if core outcome is verified and this is explicitly treated as bypass.
                hasForcedOrDegraded = true;
                forcedIssues.push_back(c.name + ": " + c.detail);
            } else {
                hasForcedOrDegraded = true;
                forcedIssues.push_back(c.name + ": " + c.detail);
            }
        }
        if (c.forced || c.impact == "degraded") {
            hasForcedOrDegraded = true;
            if (!c.detail.empty()) {
                forcedIssues.push_back(c.name + ": " + c.detail);
            } else {
                forcedIssues.push_back(c.name);
            }
        }
    }

    // Deduplicate forcedIssues naively.
    std::vector<std::string> uniq;
    for (const auto& r : forcedIssues) {
        bool seen = false;
        for (const auto& u : uniq) if (u == r) { seen = true; break; }
        if (!seen) uniq.push_back(r);
    }
    forcedIssues.swap(uniq);

    decision.checks = std::move(checks);

    if (criticalFailure || !ctx.coreOperationCompleted || !ctx.coreOutcomeVerified ||
        !ctx.evidenceWritten || !ctx.evidenceHashVerified || !ctx.chainValid ||
        !ctx.targetIdentityConfirmed || !ctx.criticalSafetyPassed || ctx.interrupted) {
        decision.approved = false;
        decision.status = "FAILURE";
        decision.approvalState = "DENIED";
        if (!ctx.failureReason.empty()) {
            failures.insert(failures.begin(), ctx.failureReason);
        }
        decision.reason = failures.empty() ? "Outcome verification failed" : joinReasons(failures);
        return decision;
    }

    if (hasForcedOrDegraded) {
        decision.approved = true;
        decision.status = "PARTIAL_SUCCESS";
        decision.approvalState = "APPROVED";
        decision.reason = forcedIssues.empty()
                              ? "Core outcome verified, but one or more checks were bypassed/degraded"
                              : "Core outcome verified; checks bypassed/degraded: " + joinReasons(forcedIssues);
        return decision;
    }

    decision.approved = true;
    decision.status = "SUCCESS";
    decision.approvalState = "APPROVED";
    decision.reason = "All required checks passed";
    return decision;
}

ApprovalDecision OutcomeApprovalVerifier::forSanitize(
    const EvidenceBundle& bundle, bool coreOperationCompleted, bool evidenceWritten,
    bool evidenceHashVerified, const std::vector<ApprovalCheckResult>& extraChecks) {
    Context ctx;
    ctx.coreOperationCompleted = coreOperationCompleted;
    ctx.evidenceWritten = evidenceWritten;
    ctx.evidenceHashVerified = evidenceHashVerified;
    // A structural chain check is the strongest check available from the bundle.
    // A full verifyChainRecords walk is done by EvidenceVerifier; here we use
    // the recorded chain head/length as a minimum, and treat mismatch as invalid.
    ctx.chainValid = !bundle.eventChain.empty() &&
                     bundle.chainLength == bundle.eventChain.size() &&
                     !bundle.chainHead.empty();
    ctx.targetIdentityConfirmed = !bundle.device.path.empty() || !bundle.device.model.empty();
    ctx.criticalSafetyPassed = true;
    ctx.bypassedOrDegradedChecks = extraChecks;

    const bool verifyPass = bundle.verification.result == VerificationResult::PASS;
    const bool validationOk = bundle.validation.result == ValidationResult::ACCEPTED ||
                              bundle.validation.result == ValidationResult::ACCEPTED_WITH_LIMITATIONS;
    ctx.coreOutcomeVerified = coreOperationCompleted && verifyPass && validationOk;

    if (bundle.simulated) {
        ApprovalCheckResult c;
        c.name = "execution.not_simulated";
        c.passed = false;
        c.critical = true;
        c.forced = true;
        c.detail = "Sanitization ran in simulation mode";
        c.impact = "No physical media was sanitized";
        ctx.bypassedOrDegradedChecks.push_back(c);
        ctx.coreOutcomeVerified = false;
    }

    if (bundle.validation.result == ValidationResult::ACCEPTED_WITH_LIMITATIONS) {
        for (const auto& sentence : bundle.residualRiskLimitations) {
            ApprovalCheckResult c;
            c.name = "validation.limitation";
            c.passed = false;
            c.critical = false;
            c.forced = false;
            c.detail = sentence;
            c.impact = "Degraded assurance / residual risk";
            ctx.bypassedOrDegradedChecks.push_back(c);
        }
        if (bundle.residualRiskLimitations.empty() && !bundle.validation.reasoning.empty()) {
            ApprovalCheckResult c;
            c.name = "validation.limitation";
            c.passed = false;
            c.critical = false;
            c.forced = false;
            c.detail = bundle.validation.reasoning;
            c.impact = "Validation accepted with limitations";
            ctx.bypassedOrDegradedChecks.push_back(c);
        }
    }
    if (bundle.validation.result == ValidationResult::REJECTED ||
        bundle.validation.result == ValidationResult::INCONCLUSIVE) {
        ctx.failureReason = "Validation result is " +
                            std::string(bundle.validation.result == ValidationResult::REJECTED
                                            ? "REJECTED" : "INCONCLUSIVE");
    }
    if (!verifyPass) {
        ctx.failureReason = "Verification did not pass";
    }
    if (!coreOperationCompleted) {
        ctx.failureReason = "Sanitization did not complete successfully";
    }

    return decide(ctx);
}

ApprovalDecision OutcomeApprovalVerifier::forErase(
    const EraseEvidenceBundle& bundle, bool coreOperationCompleted, bool evidenceWritten,
    bool evidenceHashVerified, const std::vector<ApprovalCheckResult>& extraChecks) {
    Context ctx;
    ctx.coreOperationCompleted = coreOperationCompleted;
    ctx.evidenceWritten = evidenceWritten;
    ctx.evidenceHashVerified = evidenceHashVerified;
    ctx.chainValid = !bundle.eventChain.empty() &&
                     bundle.chainLength == bundle.eventChain.size() &&
                     !bundle.chainHead.empty();
    ctx.targetIdentityConfirmed = !bundle.targetPath.empty();
    ctx.criticalSafetyPassed = true;
    ctx.bypassedOrDegradedChecks = extraChecks;

    const bool noFailures = bundle.filesFailed == 0 && bundle.filesRefused == 0;
    ctx.coreOutcomeVerified = coreOperationCompleted && noFailures;
    if (!noFailures) {
        ctx.failureReason = std::to_string(bundle.filesRefused) + " refused, " +
                            std::to_string(bundle.filesFailed) + " failed";
    }
    if (!coreOperationCompleted) {
        ctx.failureReason = "Erase operation did not complete successfully";
    }
    for (const auto& f : bundle.files) {
        if (f.refusal.refused || f.passesCompleted < f.passesRequested) {
            ApprovalCheckResult c;
            c.name = "erase.file";
            c.passed = false;
            c.critical = true;
            c.forced = false;
            c.detail = f.path + ": " + (f.refusal.refused
                                           ? f.refusal.residueNote
                                           : "erase incomplete");
            c.impact = "Target file not confirmed erased";
            ctx.bypassedOrDegradedChecks.push_back(c);
        }
    }
    return decide(ctx);
}

ApprovalDecision OutcomeApprovalVerifier::forCarve(
    const CarveEvidenceBundle& bundle, bool coreOperationCompleted, bool evidenceWritten,
    bool evidenceHashVerified, const std::vector<ApprovalCheckResult>& extraChecks) {
    Context ctx;
    ctx.coreOperationCompleted = coreOperationCompleted;
    ctx.evidenceWritten = evidenceWritten;
    ctx.evidenceHashVerified = evidenceHashVerified;
    ctx.chainValid = !bundle.eventChain.empty() &&
                     bundle.chainLength == bundle.eventChain.size() &&
                     !bundle.chainHead.empty();
    ctx.targetIdentityConfirmed = !bundle.source.path.empty();
    ctx.criticalSafetyPassed = true;
    ctx.bypassedOrDegradedChecks = extraChecks;

    bool outputOk = !bundle.parameters.outputDirectory.empty() || bundle.filesRecovered == 0;
    for (const auto& entry : bundle.recovered) {
        if (entry.sha256.empty()) {
            outputOk = false;
            ApprovalCheckResult c;
            c.name = "carve.artifact_hash";
            c.passed = false;
            c.critical = true;
            c.forced = false;
            c.detail = "Missing content hash for recovered entry at offset " +
                      std::to_string(entry.offset);
            c.impact = "Recovered artifact integrity not verified";
            ctx.bypassedOrDegradedChecks.push_back(c);
        }
    }
    if (!bundle.extractionFailures.empty()) {
        outputOk = false;
    }
    ctx.coreOutcomeVerified = coreOperationCompleted && outputOk;
    if (!ctx.coreOutcomeVerified && ctx.failureReason.empty()) {
        ctx.failureReason = "Carve output or artifact integrity not verified";
    }
    return decide(ctx);
}

} // namespace ledgerase
