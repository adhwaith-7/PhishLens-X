
import jsPDF from "jspdf";
import autoTable from "jspdf-autotable";
import type { InvestigationResult } from "../services/api";

const COLORS = {
  dark: [15, 23, 42] as [number, number, number],
  muted: [100, 116, 139] as [number, number, number],
  green: [5, 150, 105] as [number, number, number],
  red: [220, 38, 38] as [number, number, number],
  orange: [234, 88, 12] as [number, number, number],
  amber: [217, 119, 6] as [number, number, number],
};

function clean(value: unknown, fallback = "Not available"): string {
  if (value === null || value === undefined || value === "") {
    return fallback;
  }

  if (Array.isArray(value)) {
    return value.length ? value.map(String).join(", ") : fallback;
  }

  return String(value);
}

function formatDate(value: unknown): string {
  if (!value) return "Not available";

  const date = new Date(String(value));

  if (Number.isNaN(date.getTime())) {
    return String(value);
  }

  return date.toLocaleDateString("en-IN", {
    day: "2-digit",
    month: "short",
    year: "numeric",
  });
}

function severityColor(severity: string): [number, number, number] {
  switch (severity.toLowerCase()) {
    case "critical":
    case "high":
      return COLORS.red;
    case "medium":
      return COLORS.amber;
    case "low":
      return COLORS.orange;
    default:
      return COLORS.green;
  }
}

export function exportPDF(result: InvestigationResult) {
  const doc = new jsPDF();

  const pageWidth = doc.internal.pageSize.getWidth();
  const pageHeight = doc.internal.pageSize.getHeight();
  const margin = 15;
  const contentWidth = pageWidth - margin * 2;

  const risk = result.risk_assessment;
  const severity = clean(risk?.severity, "Unknown");
  const score = Number(risk?.risk_score ?? 0);

  let y = 20;

  // Header
  doc.setFillColor(...COLORS.dark);
  doc.rect(0, 0, pageWidth, 35, "F");

  doc.setTextColor(255, 255, 255);
  doc.setFont("helvetica", "bold");
  doc.setFontSize(20);
  doc.text("PhishLens X", margin, 16);

  doc.setFont("helvetica", "normal");
  doc.setFontSize(9);
  doc.text("URL SECURITY INVESTIGATION REPORT", margin, 24);

  // Investigation overview
  doc.setTextColor(...COLORS.dark);
  y = 46;

  doc.setFont("helvetica", "bold");
  doc.setFontSize(13);
  doc.text("Investigation Overview", margin, y);
  y += 9;

  doc.setFont("helvetica", "normal");
  doc.setFontSize(9);
  doc.setTextColor(...COLORS.muted);
  doc.text("Analyzed URL", margin, y);
  y += 5;

  doc.setTextColor(...COLORS.dark);

  const urlLines = doc.splitTextToSize(
    clean(result.analyzed_url),
    contentWidth
  );

  doc.text(urlLines, margin, y);
  y += urlLines.length * 4.5 + 5;

  autoTable(doc, {
    startY: y,
    margin: { left: margin, right: margin },
    theme: "grid",
    head: [["Domain", "Analysis Date", "Risk Score", "Severity"]],
    body: [[
      clean(result.hostname),
      new Date().toLocaleDateString("en-IN"),
      `${score}/100`,
      severity,
    ]],
    headStyles: {
      fillColor: COLORS.dark,
      fontSize: 8,
    },
    bodyStyles: {
      fontSize: 8,
      cellPadding: 3,
    },
    didParseCell(data) {
      if (data.section === "body" && data.column.index === 3) {
        data.cell.styles.textColor = severityColor(severity);
        data.cell.styles.fontStyle = "bold";
      }
    },
  });

  y = (doc as any).lastAutoTable.finalY + 10;

  // Risk assessment
  doc.setFont("helvetica", "bold");
  doc.setFontSize(13);
  doc.setTextColor(...COLORS.dark);
  doc.text("Risk Assessment", margin, y);
  y += 7;

  doc.setFont("helvetica", "bold");
  doc.setFontSize(22);
  doc.setTextColor(...severityColor(severity));
  doc.text(`${score}/100`, margin, y + 7);

  doc.setFontSize(10);
  doc.text(severity.toUpperCase(), margin + 35, y + 2);

  doc.setFont("helvetica", "normal");
  doc.setFontSize(9);
  doc.setTextColor(...COLORS.dark);

  const assessment = doc.splitTextToSize(
    clean(risk?.assessment),
    contentWidth
  );

  doc.text(assessment, margin, y + 15);
  y += 20 + assessment.length * 4.5;

  // Key findings
  const findings = Array.isArray(result.key_findings)
    ? result.key_findings
    : [];

  doc.setFont("helvetica", "bold");
  doc.setFontSize(13);
  doc.text("Key Findings", margin, y);
  y += 5;

  const findingRows = findings.length
    ? findings.map((item: any) => [
        clean(item.indicator),
        clean(item.type).toUpperCase(),
        clean(item.description),
      ])
    : [[
        "No findings reported",
        "-",
        "No significant findings were returned.",
      ]];

  autoTable(doc, {
    startY: y,
    margin: { left: margin, right: margin },
    head: [["Finding", "Type", "Explanation"]],
    body: findingRows,
    theme: "striped",
    headStyles: {
      fillColor: COLORS.dark,
      fontSize: 8,
    },
    bodyStyles: {
      fontSize: 8,
      cellPadding: 3,
      overflow: "linebreak",
    },
    columnStyles: {
      0: { cellWidth: 38 },
      1: { cellWidth: 23 },
      2: { cellWidth: "auto" },
    },
  });

  y = (doc as any).lastAutoTable.finalY + 10;

  // Domain and infrastructure
  if (y > pageHeight - 55) {
    doc.addPage();
    y = 20;
  }

  doc.setFont("helvetica", "bold");
  doc.setFontSize(13);
  doc.setTextColor(...COLORS.dark);
  doc.text("Domain & Infrastructure", margin, y);
  y += 5;

  const ipList = Array.isArray(result.ip_analysis)
    ? result.ip_analysis
    : [];

  const asnList = Array.isArray(result.asn_analysis)
    ? result.asn_analysis
    : [];

  const registration = result.domain_registration as any;

  const ageDays = Number(registration?.domain_age_days);

  const domainAge =
    Number.isFinite(ageDays) && ageDays >= 0
      ? `${(ageDays / 365.25).toFixed(1)} years`
      : "Not available";

  const hostingOrganisations = asnList
    .map((item: any) => item.organization)
    .filter(Boolean);

  const infrastructureRows = [
    [
      "IP Address",
      ipList.map((ip: any) => clean(ip.ip_address)).join(", ") || "Not available",
    ],
    [
      "IP Classification",
      ipList.map((ip: any) => clean(ip.classification)).join(", ") || "Not available",
    ],
    [
      "Hosting Organisation",
      hostingOrganisations.join(", ") || "Not available",
    ],
    ["Registrar", clean(registration?.registrar)],
    ["Domain Created", formatDate(registration?.creation_date)],
    ["Domain Expires", formatDate(registration?.expiration_date)],
    ["Domain Age", domainAge],
  ];

  autoTable(doc, {
    startY: y,
    margin: { left: margin, right: margin },
    theme: "grid",
    body: infrastructureRows,
    columnStyles: {
      0: { cellWidth: 48, fontStyle: "bold" },
      1: { cellWidth: "auto" },
    },
    styles: {
      fontSize: 8,
      cellPadding: 3,
      overflow: "linebreak",
    },
  });

  y = (doc as any).lastAutoTable.finalY + 4;

  if (hostingOrganisations.length > 0) {
    doc.setFont("helvetica", "italic");
    doc.setFontSize(7.5);
    doc.setTextColor(...COLORS.muted);

    const hostingNote =
      "Note: The hosting organisation identifies the network or infrastructure provider. It does not establish domain ownership or prove that the organisation operates this website.";

    const noteLines = doc.splitTextToSize(hostingNote, contentWidth);
    doc.text(noteLines, margin, y);

    y += noteLines.length * 4 + 5;
  }


  // Redirect analysis
  if (y > pageHeight - 65) {
    doc.addPage();
    y = 20;
  }

  const redirect = result.redirect_analysis;
  const redirectChain = Array.isArray(redirect?.redirect_chain)
    ? redirect.redirect_chain
    : [];

  doc.setFont("helvetica", "bold");
  doc.setFontSize(13);
  doc.setTextColor(...COLORS.dark);
  doc.text("Redirect Analysis", margin, y);
  y += 7;

  if (redirect) {
    const redirectRows = [
      ["Redirects followed", String(redirect.redirect_count ?? 0)],
      ["Analysis status", clean(redirect.status)],
      ["Original URL", clean(redirect.original_url)],
      ["Final destination", clean(redirect.final_url)],
    ];

    autoTable(doc, {
      startY: y,
      margin: { left: margin, right: margin },
      theme: "grid",
      body: redirectRows,
      columnStyles: {
        0: { cellWidth: 48, fontStyle: "bold" },
        1: { cellWidth: "auto" },
      },
      styles: {
        fontSize: 8,
        cellPadding: 2.5,
        overflow: "linebreak",
      },
    });

    y = (doc as any).lastAutoTable.finalY + 5;

    if (redirect.error) {
      doc.setFont("helvetica", "italic");
      doc.setFontSize(8);
      doc.setTextColor(...COLORS.orange);

      const errorLines = doc.splitTextToSize(
        `Redirect analysis note: ${redirect.error}`,
        contentWidth
      );

      doc.text(errorLines, margin, y);
      y += errorLines.length * 4 + 4;
    }

    if (redirectChain.length > 0) {
      if (y > pageHeight - 45) {
        doc.addPage();
        y = 20;
      }

      doc.setFont("helvetica", "bold");
      doc.setFontSize(10);
      doc.setTextColor(...COLORS.dark);
      doc.text("Redirect Chain", margin, y);
      y += 4;

      const chainRows = redirectChain.map((hop, index) => [
        String(index + 1),
        `HTTP ${hop.status_code ?? "N/A"}`,
        clean(hop.url),
        clean(hop.resolved_ip),
      ]);

      autoTable(doc, {
        startY: y,
        margin: { left: margin, right: margin },
        theme: "striped",
        head: [["Step", "Status", "URL", "Resolved IP"]],
        body: chainRows,
        headStyles: {
          fillColor: COLORS.dark,
          fontSize: 7,
        },
        bodyStyles: {
          fontSize: 7,
          cellPadding: 2.5,
          overflow: "linebreak",
        },
        columnStyles: {
          0: { cellWidth: 12 },
          1: { cellWidth: 25 },
          2: { cellWidth: "auto" },
          3: { cellWidth: 35 },
        },
      });

      y = (doc as any).lastAutoTable.finalY + 8;
    } else {
      doc.setFont("helvetica", "normal");
      doc.setFontSize(8);
      doc.setTextColor(...COLORS.muted);
      doc.text("No redirects were recorded.", margin, y);
      y += 10;
    }
  } else {
    doc.setFont("helvetica", "normal");
    doc.setFontSize(8);
    doc.setTextColor(...COLORS.muted);
    doc.text("Redirect analysis data is not available.", margin, y);
    y += 10;
  }

  // Analysis coverage
  if (y > pageHeight - 50) {
    doc.addPage();
    y = 20;
  }

  const coverage = result.analysis_coverage;

  doc.setFont("helvetica", "bold");
  doc.setFontSize(13);
  doc.setTextColor(...COLORS.dark);
  doc.text("Analysis Coverage", margin, y);
  y += 7;

  const coverageRows = [
    ["Completed", String(coverage?.completed_count ?? 0)],
    ["Partially completed", String(coverage?.partial_count ?? 0)],
    ["Blocked", String(coverage?.blocked_count ?? 0)],
    ["Failed", String(coverage?.failed_count ?? 0)],
    ["Skipped", String(coverage?.skipped_count ?? 0)],
    ["Total modules", String(coverage?.total_count ?? 0)],
  ];


  autoTable(doc, {
    startY: y,
    margin: { left: margin, right: margin },
    theme: "grid",
    body: coverageRows,
    columnStyles: {
      0: { cellWidth: 48, fontStyle: "bold" },
      1: { cellWidth: "auto" },
    },
    styles: {
      fontSize: 8,
      cellPadding: 2.5,
    },
  });

  y = (doc as any).lastAutoTable.finalY + 8;

  // Threat intelligence
  if (y > pageHeight - 45) {
    doc.addPage();
    y = 20;
  }

  doc.setFont("helvetica", "bold");
  doc.setFontSize(13);
  doc.setTextColor(...COLORS.dark);
  doc.text("Threat Intelligence", margin, y);
  y += 5;

  const intel = result.external_intelligence as any;
  const urlhaus = intel?.urlhaus;
  const virustotal = intel?.virustotal;

  const intelRows = [
    [
      "URLhaus",
      clean(urlhaus?.status),
      clean(urlhaus?.message ?? urlhaus?.reason),
    ],
    [
      "VirusTotal",
      clean(virustotal?.status),
      clean(virustotal?.message ?? virustotal?.reason),
    ],
  ];

  autoTable(doc, {
    startY: y,
    margin: { left: margin, right: margin },
    head: [["Source", "Status", "Details"]],
    body: intelRows,
    theme: "striped",
    headStyles: {
      fillColor: COLORS.dark,
      fontSize: 8,
    },
    bodyStyles: {
      fontSize: 8,
      cellPadding: 3,
      overflow: "linebreak",
    },
  });

  y = (doc as any).lastAutoTable.finalY + 10;

  // Recommendations
  if (y > pageHeight - 45) {
    doc.addPage();
    y = 20;
  }

  doc.setFont("helvetica", "bold");
  doc.setFontSize(13);
  doc.setTextColor(...COLORS.dark);
  doc.text("Recommended Actions", margin, y);
  y += 7;

  const recommendations = Array.isArray(result.recommendations)
    ? result.recommendations
    : [];

  doc.setFont("helvetica", "normal");
  doc.setFontSize(9);
  doc.setTextColor(...COLORS.dark);

  if (recommendations.length) {
    recommendations.forEach((recommendation: string) => {
      const lines = doc.splitTextToSize(
        `• ${recommendation}`,
        contentWidth - 3
      );

      if (y + lines.length * 5 > pageHeight - 20) {
        doc.addPage();
        y = 20;
      }

      doc.text(lines, margin, y);
      y += lines.length * 5 + 3;
    });
  } else {
    doc.text("No specific recommendations were returned.", margin, y);
    y += 5;
  }

  // Disclaimer
  y += 7;

  if (y > pageHeight - 25) {
    doc.addPage();
    y = 20;
  }

  doc.setFontSize(8);
  doc.setTextColor(...COLORS.muted);

  const disclaimer =
    "Disclaimer: This report provides automated indicators for investigation. A risk score does not independently prove that a website is malicious or safe. Verify findings before taking action.";

  doc.text(
    doc.splitTextToSize(disclaimer, contentWidth),
    margin,
    y
  );

  // Page numbers
  const pageCount = doc.getNumberOfPages();

  for (let page = 1; page <= pageCount; page++) {
    doc.setPage(page);
    doc.setFontSize(8);
    doc.setTextColor(...COLORS.muted);

    doc.text(
      `PhishLens X | Page ${page} of ${pageCount}`,
      pageWidth - margin,
      pageHeight - 8,
      { align: "right" }
    );
  }

  const hostname = result.hostname.replace(/[^a-zA-Z0-9.-]/g, "_");
  const date = new Date().toISOString().slice(0, 10);

  doc.save(`PhishLens_Report_${hostname}_${date}.pdf`);
}
