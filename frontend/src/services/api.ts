
const API_BASE_URL = "http://127.0.0.1:8000";

export interface URLAnalysisRequest {
  url: string;
  include_external_intel: boolean;
}

export interface RedirectHop {
  url: string;
  status_code: number;
  resolved_ip?: string;
}

export interface RedirectAnalysis {
  original_url: string;
  status: string;
  redirect_count: number;
  redirect_chain: RedirectHop[];
  final_url?: string;
  error?: string;
}

export interface RiskEvidence {
  indicator: string;
  points: number;
  reason: string;
}

export interface KeyFinding {
  type: string;
  indicator: string;
  description: string;
}

export interface BrandFinding {
  brand: string;
  submitted_domain: string;
  registrable_domain: string;
  matched_label: string;
  matched_component: string;
  similarity_score: number;
  edit_distance: number;
  brand_name_present: boolean;
  possible_impersonation: boolean;
  detection_method: string;
}

export interface UnicodeCharacter {
  character: string;
  unicode: string;
  name: string;
  script: string;
}

export interface UnicodeAnalysis {
  original_domain: string;
  unicode_domain: string;
  ascii_punycode: string;
  contains_unicode: boolean;
  unicode_characters: unknown[];
  scripts_detected: string[];
  mixed_scripts: boolean;
  confusable_characters: unknown[];
  character_analysis: UnicodeCharacter[];
}

export interface IPAnalysis {
  ip_address: string;
  classification: string;
  version?: string;
  is_global?: boolean;
  reverse_dns_name?: string;
  is_private?: boolean;
  is_loopback?: boolean;
}

export interface ASNAnalysis {
  ip: string;
  status: string;
  asn?: string;
  organization?: string;
  organization_domain?: string;
  country?: string;
  country_code?: string;
  source?: string;
}

export interface DomainRegistration {
  domain: string;
  status: string;
  registrar?: string;
  creation_date?: string;
  expiration_date?: string;
  updated_date?: string;
  domain_age_days?: number;
  nameservers?: string[];
  registration_status?: string[];
  source?: string;
}

export interface DNSRecord {
  status?: string;
  records?: string[];
  count?: number;
}

export interface DNSAnalysis {
  hostname: string;
  status: string;
  hostname_records?: Record<string, DNSRecord>;
  domain_records?: Record<string, DNSRecord>;
  email_security?: {
    spf?: {
      found: boolean;
      records: string[];
      lookup_status?: string;
    };
    dmarc?: {
      found: boolean;
      records: string[];
      lookup_status?: string;
    };
  };
}

export interface ThreatIntelSource {
  status: string;
  reason?: string;
  message?: string;
  matched?: boolean;
  [key: string]: unknown;
}

export interface VirusTotalAnalysis extends ThreatIntelSource {
  reputation?: number;
  analysis_date?: number;
  analysis_stats?: {
    malicious?: number;
    suspicious?: number;
    harmless?: number;
    undetected?: number;
    timeout?: number;
  };
  total_engines?: number;
}

export interface ExternalIntelligence {
  enabled: boolean;
  urlhaus?: ThreatIntelSource;
  virustotal?: VirusTotalAnalysis;
}

export interface AnalysisCoverage {
  completed_count: number;
  partial_count: number;
  blocked_count: number;
  failed_count: number;
  skipped_count: number;
  total_count: number;
  details: {
    completed: string[];
    partial: string[];
    blocked: string[];
    failed: string[];
    skipped: string[];
  };
}

export interface InvestigationResult {
  project: string;
  status: string;
  analyzed_url: string;
  hostname: string;

  redirect_analysis: RedirectAnalysis;

  url_analysis?: Record<string, unknown>;
  unicode_analysis?: UnicodeAnalysis;

  brand_impersonation?: {
    findings: BrandFinding[];
    detection_count: number;
  };

  dns_analysis?: DNSAnalysis;
  ip_analysis?: IPAnalysis[];
  asn_analysis?: ASNAnalysis[];
  domain_registration?: DomainRegistration;

  external_intelligence?: ExternalIntelligence;

  risk_assessment: {
    risk_score: number;
    severity: string;
    evidence_count: number;
    evidence: RiskEvidence[];
    assessment: string;
  };

  key_findings: KeyFinding[];
  recommendations: string[];

  analysis_coverage: AnalysisCoverage;
}

export async function analyzeURL(
  request: URLAnalysisRequest
): Promise<InvestigationResult> {
  const response = await fetch(`${API_BASE_URL}/analyze`, {
    method: "POST",
    headers: {
      "Content-Type": "application/json",
    },
    body: JSON.stringify(request),
  });

  if (!response.ok) {
    const errorData: unknown = await response.json().catch(() => null);

    let message = `Analysis failed with status ${response.status}`;

    if (
      typeof errorData === "object" &&
      errorData !== null &&
      "detail" in errorData
    ) {
      const detail = errorData.detail;

      if (typeof detail === "string") {
        message = detail;
      } else if (Array.isArray(detail) && detail.length > 0) {
        const firstError = detail[0];

        if (
          typeof firstError === "object" &&
          firstError !== null &&
          "msg" in firstError &&
          typeof firstError.msg === "string"
        ) {
          message = firstError.msg;
        }
      }
    }

    throw new Error(message);
  }

  return (await response.json()) as InvestigationResult;
}
