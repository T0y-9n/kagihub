function passwordCaptureFailure(result, queueLimit = 10) {
  if (!result || result.notificationDelivered === true) return null;
  // English in browsers that are not Japanese (_locales/); the Japanese text is what remains without chrome.i18n.
  // It lives inside the function because classic content scripts share one global scope.
  const message = (name, japanese, value) => globalThis.chrome?.i18n?.getMessage?.(name, value) || japanese;
  if (result.error === "VAULT_NOT_BOUND") {
    return {
      kind: "vault-not-bound",
      message: result.appConfigured === true
        ? message("captureUnlock", "このログイン情報は保存されていません。鍵ハブを開いて解錠してください。初回は「ブラウザ自動入力」から拡張機能IDを登録して接続し、サイトで再度ログインしてください。")
        : message("captureConnect", "このログイン情報は保存されていません。拡張の「接続設定」で鍵ハブのURLを登録して保存し、金庫を解錠してください。初回は「ブラウザ自動入力」から拡張機能IDを登録して接続し、サイトで再度ログインしてください。"),
    };
  }
  if (result.error === "CAPTURE_FAILED") {
    return {
      kind: "capture-failed",
      message: message("captureFailed", "このログイン情報は保存されていません。拡張機能の一時保存に失敗しました。鍵ハブの候補を確認し、見当たらない場合は対象サイトで再度ログインしてください。"),
    };
  }
  if (result.error === "CAPTURE_QUEUE_FULL") {
    return {
      kind: "queue-full",
      message: message("captureQueueFull", `保存候補が上限の${queueLimit}件に達しました。このログイン情報は保存されていません。鍵ハブで既存の候補を確認してください。`, String(queueLimit)),
    };
  }
  return null;
}

globalThis.__keyVaultPasswordCaptureFeedback = Object.freeze({ failure: passwordCaptureFailure });
