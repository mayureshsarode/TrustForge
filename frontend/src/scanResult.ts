// Interpretation of scan responses, kept free of React so it can be tested directly.
// A null/undefined score means "not assessed" and must never be displayed as 0% or Safe.

export type Banner = 'SAFE' | 'SUSPICIOUS' | 'MALICIOUS' | 'INCONCLUSIVE';

export function knownScore(...candidates: unknown[]): number | null {
    for (const c of candidates) {
        if (typeof c === 'number' && Number.isFinite(c)) return c;
    }
    return null;
}

export function formatScore(score: number | null): string {
    return score === null ? 'N/A' : `${Math.round(score * 100)}%`;
}

export function bannerFor(scan: { classification?: string; threat_probability?: number | null } | null): Banner {
    if (!scan || scan.classification === 'Inconclusive' || typeof scan.threat_probability !== 'number') {
        return 'INCONCLUSIVE';
    }
    if (scan.threat_probability > 60) return 'MALICIOUS';
    if (scan.threat_probability > 25) return 'SUSPICIOUS';
    return 'SAFE';
}

export function formatAmount(amount?: number | null, currency?: string | null, valid = true): string {
    if (amount == null) return valid ? 'Entered by payer' : 'Invalid or not stated';
    return currency ? `${currency} ${amount.toLocaleString('en-IN')}` : `${amount} (currency not stated)`;
}

const DECODE_LABELS: Record<string, string> = {
    invalid_image: 'Image could not be read',
    no_qr: 'No QR code found',
    unreadable_qr: 'QR code found but unreadable',
    partial: 'Some QR codes could not be read',
    decoded: 'Decoded',
    error: 'QR decoding failed',
};

export function decodeLabel(status?: string): string | null {
    return status ? DECODE_LABELS[status] ?? null : null;
}

const FETCH_LABELS: Record<string, string> = {
    fetched: 'Website inspected',
    skipped: 'Address checked only; website not opened',
    timeout: 'Website timed out',
    http_error: 'Website returned an error',
    dns_error: 'Address could not be resolved',
    redirect_limit: 'Too many redirects; destination unknown',
    redirect_loop: 'Redirect loop; destination unknown',
    client_redirect: 'Redirects in the browser; destination not checked',
    captcha_gate: 'Blocked by a CAPTCHA',
    login_wall: 'Login required; not attempted',
    non_html: 'Not a web page',
    blocked_ssrf: 'Destination not permitted; not opened',
    error: 'Website could not be reached',
};

export function fetchLabel(status: string): string {
    return FETCH_LABELS[status] ?? 'Inspection incomplete';
}

const MISMATCH_LABELS: Record<string, string> = {
    contradiction: 'Contradicts the message',
    consistent: 'Consistent with the message',
    ambiguous: 'Unclear from the message',
    insufficient_context: 'No clear message to compare with',
    not_applicable: 'Not applicable',
};

export function mismatchLabel(status?: string): string {
    return (status && MISMATCH_LABELS[status]) || 'Not assessed';
}

export type RiskLevel = 'high' | 'medium' | 'low' | 'unknown';

export function riskOf(scan: { classification?: string; threat_probability?: number | null } | null): { level: RiskLevel; label: string } {
    if (bannerFor(scan) === 'INCONCLUSIVE') return { level: 'unknown', label: 'Not verified' };
    const score = scan!.threat_probability as number;
    if (score >= 80) return { level: 'high', label: 'Critical risk' };
    if (score >= 55) return { level: 'high', label: 'High risk' };
    if (score >= 25) return { level: 'medium', label: 'Medium risk' };
    return { level: 'low', label: 'Low risk' };
}

// A scan from the server's history has the same parts as a live result, but stored as JSON text.
export function fromHistory(row: any): any {
    let evidence: any = {};
    try {
        evidence = JSON.parse(row.link_qr_evidence || '{}');
    } catch { /* older or damaged record: show the scores that remain */ }
    const inconclusive = row.classification === 'Inconclusive';
    return {
        ...(evidence.scan_status ?? {}),
        scan_id: row.id,
        classification: row.classification,
        threat_probability: inconclusive ? null : row.final_score,
        llm_threat_report: row.llm_threat_report,
        link_qr_analysis: evidence.url_analyses ? evidence : null,
        scam_analysis: evidence.scam_analysis ?? null,
        guidance: evidence.guidance ?? null,
        input_type: evidence.input_type ?? null,
        safe_actions: evidence.safe_actions ?? [],
        saved: true,
        features_used: {
            text_score: row.text_score || null,
            video_score: row.video_score || null,
            audio_score: row.audio_score || null,
            url_risk_score: row.url_risk_score,
            qr_mismatch_score: row.qr_mismatch_score,
            qr_risk_score: evidence.qr_risk_score ?? null,
            is_auth: Boolean(row.is_authenticated_sender),
        },
    };
}
