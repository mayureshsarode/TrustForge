import axios from 'axios';
import { getToken } from './session';

const BASE_URL = import.meta.env.VITE_API_URL || 'http://localhost:8000';

// Layer 1: Cryptographic Authentication (mounted at /layer1 in render_app)
export const LAYER1_API = import.meta.env.VITE_API_URL ? `${BASE_URL}/layer1` : 'http://localhost:8000';

// Layer 3: Central Brain & Threat Reports (mounted at /layer3 in render_app)
export const LAYER3_API = import.meta.env.VITE_API_URL ? `${BASE_URL}/layer3` : 'http://localhost:8002';

// [Module 3 Integration] Optional direct Layer 2 URL for standalone Link/QR testing
export const LAYER2_API = import.meta.env.VITE_LAYER2_API_URL || 'http://localhost:8001';

// [Module 3 Integration] TypeScript interfaces for Link, QR & Payment Analysis
export interface PaymentIntentInfo {
    scheme: string;
    intent_action: 'pay' | 'collect' | 'mandate' | 'bharatqr_pay' | 'unknown';
    vpa?: string | null;
    payee_name?: string | null;
    amount?: number | null;
    currency?: string | null;
    merchant_code?: string | null;
    transaction_note?: string | null;
    is_merchant_code_present: boolean;
    risk_flags: string[];
    action_summary?: string | null;
    validation?: {
        structure_status: 'valid' | 'incomplete' | 'invalid' | 'unsupported';
        findings: { code: string; severity: 'error' | 'warning' | 'unsupported'; field?: string | null; message: string }[];
        identity_status: string;
        identity_note: string;
    };
}

export interface QrPayloadItem {
    raw_payload: string;
    decoder_engine: string;
    preprocess_stage: string;
    payload_type: 'url' | 'payment_intent' | 'phone' | 'sms' | 'wifi' | 'plain_text';
    payment_intent?: PaymentIntentInfo | null;
    extracted_urls: string[];
    occurrences?: { qr_index: number; bounding_box?: number[][] | null }[];
    analysis_status?: 'analyzed' | 'unsupported' | 'payload_too_long';
    // null = not assessed; never treat as zero risk
    qr_risk_score?: number | null;
    qr_risk_reasons?: string[];
    claim_mismatch_score: number | null;
    claim_mismatch_status?: string;
    claim_mismatch_reasons: string[];
}

export interface RedirectHop {
    hop_index: number;
    url: string;
    status_code?: number | null;
    location?: string | null;
    resolved_ip?: string | null;
    blocked_reason?: string | null;
}

export interface CredentialPaymentPromptEvidence {
    has_login_form: boolean;
    has_password_field: boolean;
    has_otp_pin_prompt: boolean;
    has_card_prompt: boolean;
    has_upi_payment_prompt: boolean;
    has_kyc_id_prompt: boolean;
    has_captcha_gate: boolean;
    has_login_wall: boolean;
    external_form_actions: string[];
    matched_indicators: string[];
    page_title?: string | null;
}

export interface UrlAnalysisItem {
    original_url: string;
    final_url: string;
    effective_domain?: string | null;
    final_domain?: string | null;
    source: string;
    sources?: string[];
    analysis_status?: 'analyzed' | 'partial' | 'invalid_url' | 'unsupported_scheme' | 'error';
    incomplete_reason?: string | null;
    url_risk_score: number | null;
    is_typosquat: boolean;
    is_homoglyph: boolean;
    is_punycode: boolean;
    is_shortener: boolean;
    is_raw_ip: boolean;
    is_hosted_phishing_platform: boolean;
    target_spoofed?: string | null;
    similarity_score: number;
    domain_age_days?: number | null;
    domain_age_status: 'known' | 'unknown' | 'no_domain';
    redirect_path: RedirectHop[];
    redirect_count: number;
    fetch_status: string;
    prompt_evidence?: CredentialPaymentPromptEvidence | null;
    risk_reasons: string[];
}

export interface LinkQrAnalysis {
    status: string;
    verification_status?: string;
    verdict?: string;
    incomplete_reasons?: { code: string; message: string }[];
    limitations?: string[];
    safe_actions?: string[];
    qr_risk_score?: number | null;
    url_risk_score: number | null;
    qr_mismatch_score: number | null;
    domain_age_days?: number | null;
    domain_age_status: 'known' | 'unknown' | 'no_domain';
    primary_domain?: string | null;
    qr_analysis: {
        qr_detected: boolean;
        decode_status?: string;
        qr_count: number;
        undecoded_qr_count?: number;
        ocr_text: string;
        payloads: QrPayloadItem[];
        qr_mismatch_score: number | null;
        mismatch_evidence: string[];
        errors: string[];
    };
    url_analyses: UrlAnalysisItem[];
    evidence: string[];
    safeguards_applied: string[];
}

export interface ScamAnalysis {
    types: { id: string; label: string; score: number }[];
    signs?: { id: string; label: string; quote: string }[];
    conversation?: { turn: number; speaker: string; stage: string; stage_label: string; sign: string; quote: string }[];
    conversation_escalates?: boolean;
    phone_numbers?: { number: string; status: 'official' | 'not_verified'; organisation?: string | null }[];
    checked_by?: string[];
    llm_reason?: string | null;
}

export type Language = 'en' | 'hi' | 'mr';
export type Guidance = Record<Language, { headline: string; types: { id: string; name: string; what: string }[]; actions: string[] }>;

// Add interceptor to include JWT token if present
axios.interceptors.request.use((config) => {
    const token = getToken();
    if (token) {
        config.headers.Authorization = `Bearer ${token}`;
    }
    return config;
});

export const api = {
    googleLogin: async (token: string) => {
        try {
            const res = await axios.post(`${LAYER3_API}/brain/auth/google`, { token });
            return res.data;
        } catch (e) {
            console.error("Login failed", e);
            throw e;
        }
    },

    verifySignature: async (input: { text?: string; file?: File }) => {
        const formData = new FormData();
        if (input.text) formData.append("text", input.text);
        if (input.file) formData.append("file", input.file);
        try {
            const res = await axios.post(`${LAYER1_API}/verify`, formData);
            return res.data;
        } catch (e) {
            console.error("Layer 1 API Failed", e);
            return { is_authenticated_sender: 0 };
        }
    },
    
    analyzeUnified: async (input: { text?: string; file?: File; inputType?: string }) => {
        const formData = new FormData();
        if (input.text) formData.append("text", input.text);
        if (input.file) formData.append("file", input.file);
        if (input.inputType) formData.append("input_type", input.inputType);
        try {
            const res = await axios.post(`${LAYER3_API}/brain/orchestrate`, formData);
            return res.data;
        } catch (e) {
            console.error("Unified Analysis API Failed", e);
            throw e;
        }
    },

    // [Module 3 Integration] Direct Link, QR & Payment endpoint (optional standalone helper)
    analyzeLinkQr: async (input: { text?: string; file?: File; urls?: string[] }): Promise<LinkQrAnalysis> => {
        const formData = new FormData();
        if (input.text) formData.append("text", input.text);
        if (input.file) formData.append("file", input.file);
        if (input.urls && input.urls.length > 0) formData.append("urls", JSON.stringify(input.urls));
        try {
            const res = await axios.post(`${LAYER2_API}/analyze/link-qr`, formData);
            return res.data;
        } catch (e) {
            console.error("Layer 2 Link/QR API Failed", e);
            throw e;
        }
    },
    
    getScanHistory: async () => {
        try {
            const res = await axios.get(`${LAYER3_API}/brain/history`);
            return res.data;
        } catch (e) {
            console.error("Layer 3 History API Failed", e);
            return [];
        }
    },

    // Layer 1 Entity Portal APIs
    registerEntity: async (payload: { name: string; type: string }) => {
        try {
            const res = await axios.post(`${LAYER1_API}/entities`, payload);
            return res.data;
        } catch (e) {
            console.error("Failed to register entity", e);
            throw e;
        }
    },

    prepareSignature: async (input: { file?: File, text?: string }) => {
        const formData = new FormData();
        if (input.file) formData.append("file", input.file);
        if (input.text) formData.append("text", input.text);
        try {
            const res = await axios.post(`${LAYER1_API}/sign/prepare`, formData);
            return res.data;
        } catch (e) {
            console.error("Failed to prepare signature", e);
            throw e;
        }
    },

    submitSignature: async (payload: {
        entity_id: string;
        payload_b64: string;
        signature_b64: string;
        title?: string;
        reference_url?: string;
    }) => {
        try {
            const res = await axios.post(`${LAYER1_API}/sign/submit`, payload);
            return res.data;
        } catch (e) {
            console.error("Failed to submit signature", e);
            throw e;
        }
    },

    getEntityByName: async (name: string) => {
        try {
            const res = await axios.get(`${LAYER1_API}/entities/by-name/${encodeURIComponent(name)}`);
            return res.data;
        } catch (e) {
            console.error("Failed to get entity by name", e);
            throw e;
        }
    },

    rotateKey: async (entityId: string) => {
        try {
            const res = await axios.post(`${LAYER1_API}/entities/${entityId}/keys/rotate`);
            return res.data;
        } catch (e) {
            console.error("Failed to rotate key", e);
            throw e;
        }
    },

    getSignedAssets: async (entityId: string) => {
        try {
            const res = await axios.get(`${LAYER1_API}/entities/${entityId}/assets`);
            return res.data;
        } catch (e) {
            console.error("Failed to fetch signed assets", e);
            throw e;
        }
    }
};
