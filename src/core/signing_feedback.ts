import type { CommanderApprovalKind } from './codeReiSigningBridge'

const AUTOMATIC_FAILURE_WARNING_THRESHOLD = 3

export function signingFeedback(previousFailures: number, succeeded: boolean, approvalKind?: CommanderApprovalKind) {
  const showApprovalResult = approvalKind !== undefined
  const failures = showApprovalResult ? previousFailures
    : succeeded ? 0 : Math.min(previousFailures + 1, AUTOMATIC_FAILURE_WARNING_THRESHOLD)
  return { failures, warning: failures === AUTOMATIC_FAILURE_WARNING_THRESHOLD, showApprovalResult }
}
