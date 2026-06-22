// 화면 요소를 한곳에서 관리하여 버튼 동작을 쉽게 연결합니다.
const rawInput = document.querySelector("#rawInput");
const loadSampleBtn = document.querySelector("#loadSampleBtn");
const localAnalyzeBtn = document.querySelector("#localAnalyzeBtn");
const aiAnalyzeBtn = document.querySelector("#aiAnalyzeBtn");
const resetBtn = document.querySelector("#resetBtn");
const apiKeyInput = document.querySelector("#apiKeyInput");
const saveApiKeyBtn = document.querySelector("#saveApiKeyBtn");
const deleteApiKeyBtn = document.querySelector("#deleteApiKeyBtn");
const apiKeyStatus = document.querySelector("#apiKeyStatus");
const analysisNotice = document.querySelector("#analysisNotice");
const totalCount = document.querySelector("#totalCount");
const criticalCount = document.querySelector("#criticalCount");
const highCount = document.querySelector("#highCount");
const riskScore = document.querySelector("#riskScore");
const riskStatus = document.querySelector("#riskStatus");
const resultTableBody = document.querySelector("#resultTableBody");
const tableStatus = document.querySelector("#tableStatus");
const copyJsonBtn = document.querySelector("#copyJsonBtn");
const riskChart = document.querySelector("#riskChart");
const categoryChart = document.querySelector("#categoryChart");
const riskChartWrap = document.querySelector("#riskChartWrap");
const categoryChartWrap = document.querySelector("#categoryChartWrap");
let riskChartInstance = null;
let categoryChartInstance = null;
let latestAnalysisResults = [];
const apiKeyStorageName = "securex_api_key";
const MODEL_NAME = "gpt-4o-mini";

// 브라우저에서 index.html을 바로 열면 보안 정책 때문에 로컬 txt 파일을 직접 읽기 어렵습니다.
// 그래서 securex_voc_logs_sample.txt를 기반으로 한 화면 확인용 샘플을 문자열로 보관합니다.
const sampleText = `[2026-05-26 14:22:05] [ERROR] [SecureX-Auth] DB_CONNECTION_REFUSED - Failed to query employee roster database.
[2026-05-26 14:22:05] [ERROR] [SecureX-Core] AUTH_FAIL - Policy block applied. Redirecting target to Captive Portal.
VOC: 금일 오후부터 일부 개발팀 사용자가 사내망 인증에 실패하고 있습니다. CWP 화면이 반복 표시되며 네트워크 접속이 되지 않습니다.

[2026-05-26 15:04:20] [ERROR] [SecureX-Agent] AGENT_OFFLINE - Agent status changed to offline in management console.
VOC: 관리 콘솔에서 특정 지점 PC들의 Agent 상태가 회색으로 표시됩니다. 정책이 정상적으로 반영되지 않는 것 같습니다.

[2026-05-26 16:11:32] [WARN] [SecureX-Policy] POLICY_DELAY - Updated control policy not applied to 12 endpoints.
VOC: 보안 정책 변경 후 일부 단말에 적용이 지연되고 있습니다.`;

// OpenAI API 연결 전까지 사용할 키워드 기반 분류 기준입니다.
const classificationRules = {
  AUTH: {
    label: "인증/접근 제어",
    defaultAction: "인증 로그, 접근 정책, 사용자 계정 상태를 확인하세요.",
    codes: {
      AUTH_FAIL: { severity: "HIGH", summary: "인증 실패 발생", action: "인증 로그 확인" },
      CERT_EXPIRED: { severity: "HIGH", summary: "인증서 만료 발생", action: "인증서 갱신 상태 확인" },
      MFA_BYPASS: { severity: "CRITICAL", summary: "다중 인증 우회 의심", action: "MFA 정책과 관리자 접근 이력을 즉시 점검" },
      TOKEN_INVALID: { severity: "MEDIUM", summary: "유효하지 않은 토큰 감지", action: "토큰 발급 이력과 세션 상태 확인" }
    }
  },
  ENDPOINT: {
    label: "단말/에이전트",
    defaultAction: "단말 상태, Agent 서비스, 관리 서버 통신 상태를 확인하세요.",
    codes: {
      AGENT_OFFLINE: { severity: "HIGH", summary: "Agent 오프라인 발생", action: "Agent 서비스와 네트워크 연결 확인" },
      AGENT_CRASH: { severity: "HIGH", summary: "Agent 비정상 종료 발생", action: "Agent crash 로그와 최근 업데이트 이력 확인" },
      BSOD_REPORTED: { severity: "CRITICAL", summary: "단말 블루스크린 보고", action: "장애 단말 격리 후 드라이버와 Agent 충돌 여부 확인" }
    }
  },
  POLICY: {
    label: "정책/설정",
    defaultAction: "정책 배포 상태와 설정 변경 이력을 확인하세요.",
    codes: {
      POLICY_DELAY: { severity: "MEDIUM", summary: "정책 적용 지연 발생", action: "정책 배포 큐와 대상 그룹 매핑 확인" },
      POLICY_VIOLATION: { severity: "HIGH", summary: "정책 위반 감지", action: "위반 정책과 대상 단말의 예외 설정 확인" },
      CONFIG_ERROR: { severity: "MEDIUM", summary: "설정 오류 발생", action: "최근 설정 변경 내역과 구성값 검증" }
    }
  },
  NETWORK: {
    label: "네트워크/연결",
    defaultAction: "네트워크 경로, DNS, 방화벽, 패킷 손실 여부를 확인하세요.",
    codes: {
      TIMEOUT: { severity: "MEDIUM", summary: "연결 시간 초과 발생", action: "대상 서버 응답 시간과 네트워크 경로 확인" },
      CONNECTION_RESET: { severity: "MEDIUM", summary: "연결 초기화 발생", action: "중간 장비와 세션 차단 정책 확인" },
      DNS_FAIL: { severity: "HIGH", summary: "DNS 조회 실패 발생", action: "DNS 서버 상태와 도메인 해석 결과 확인" },
      PACKET_LOSS: { severity: "HIGH", summary: "패킷 손실 감지", action: "구간별 네트워크 품질과 장비 포트 상태 확인" }
    }
  },
  WEB: {
    label: "웹/CWP/차단",
    defaultAction: "웹 차단 정책, CWP 리다이렉션, 인증서 경고 상태를 확인하세요.",
    codes: {
      CWP_REDIRECT_FAIL: { severity: "HIGH", summary: "CWP 리다이렉션 실패 발생", action: "CWP 서버와 리다이렉션 정책 확인" },
      SSL_CERT_WARNING: { severity: "MEDIUM", summary: "SSL 인증서 경고 발생", action: "인증서 체인과 만료일 확인" },
      WEB_BLOCK: { severity: "LOW", summary: "웹 접근 차단 발생", action: "차단 URL과 웹 필터 정책 확인" }
    }
  },
  EDR: {
    label: "위협 탐지/대응",
    defaultAction: "탐지 이벤트, 프로세스 행위, 파일 변경 이력을 확인하세요.",
    codes: {
      EDR_THREAT_DETECTED: { severity: "CRITICAL", summary: "EDR 위협 탐지 발생", action: "위협 단말 격리 후 탐지 상세 내역 확인" },
      PROCESS_TERMINATED: { severity: "HIGH", summary: "프로세스 강제 종료 발생", action: "종료된 프로세스와 실행 주체 확인" },
      FILE_DELETED: { severity: "MEDIUM", summary: "파일 삭제 이벤트 발생", action: "삭제 파일 경로와 사용자 행위 이력 확인" }
    }
  },
  SYSTEM: {
    label: "시스템/서버",
    defaultAction: "서버 리소스, DB 연결, 시스템 로그를 확인하세요.",
    codes: {
      DB_CONNECTION_REFUSED: { severity: "CRITICAL", summary: "DB 연결 거부 발생", action: "DB 연결 상태와 인증 서버 로그 확인" },
      MEMORY_OVERFLOW: { severity: "CRITICAL", summary: "메모리 오버플로우 발생", action: "서버 메모리 사용량과 비정상 프로세스 확인" }
    }
  }
};

const severityScores = {
  CRITICAL: 10,
  HIGH: 5,
  MEDIUM: 2,
  LOW: 1
};

const severityRank = {
  CRITICAL: 4,
  HIGH: 3,
  MEDIUM: 2,
  LOW: 1
};

const severityColors = {
  CRITICAL: "#EF4444",
  HIGH: "#F97316",
  MEDIUM: "#EAB308",
  LOW: "#22C55E"
};

const categoryColors = {
  AUTH: "#EF4444",
  ENDPOINT: "#38BDF8",
  POLICY: "#22C55E",
  NETWORK: "#06B6D4",
  WEB: "#F97316",
  EDR: "#A855F7",
  SYSTEM: "#60A5FA"
};

const allErrorRules = Object.entries(classificationRules).flatMap(([category, categoryRule]) =>
  Object.entries(categoryRule.codes).map(([errorCode, codeRule]) => ({
    category,
    categoryLabel: categoryRule.label,
    defaultAction: categoryRule.defaultAction,
    errorCode,
    ...codeRule
  }))
);

function updateSummary(results) {
  const criticalCountValue = results
    .filter((item) => item.severity === "CRITICAL")
    .reduce((total, item) => total + item.affectedCount, 0);
  const highCountValue = results
    .filter((item) => item.severity === "HIGH")
    .reduce((total, item) => total + item.affectedCount, 0);
  const totalAffectedCount = results.reduce((total, item) => total + item.affectedCount, 0);
  const rawScore = results.reduce(
    (total, item) => total + (severityScores[item.severity] || 0) * item.affectedCount,
    0
  );
  const normalizedScore = Math.min(rawScore, 100);

  totalCount.textContent = totalAffectedCount;
  criticalCount.textContent = criticalCountValue;
  highCount.textContent = highCountValue;
  riskScore.textContent = normalizedScore;
  riskStatus.textContent = getRiskStatusText(normalizedScore);
}

function getRiskStatusText(score) {
  if (score >= 80) {
    return "위험";
  }

  if (score >= 50) {
    return "경고";
  }

  if (score >= 20) {
    return "주의";
  }

  return "정상";
}

function showInputRequiredMessage() {
  rawInput.focus();
  tableStatus.textContent = "RAW 데이터를 입력한 뒤 분석을 실행해 주세요.";
  analysisNotice.textContent = "RAW 데이터가 비어 있습니다.";
}

function sortResultsBySeverity(results) {
  return [...results].sort((a, b) => {
    const rankDiff = (severityRank[b.severity] || 0) - (severityRank[a.severity] || 0);

    if (rankDiff !== 0) {
      return rankDiff;
    }

    return a.id - b.id;
  });
}

function applyAnalysisResults(results) {
  latestAnalysisResults = sortResultsBySeverity(results).map((item, index) => ({
    ...item,
    id: index + 1
  }));

  updateSummary(latestAnalysisResults);
  renderCharts(latestAnalysisResults);
  renderTable(latestAnalysisResults);
}

function escapeHtml(value) {
  return String(value)
    .replaceAll("&", "&amp;")
    .replaceAll("<", "&lt;")
    .replaceAll(">", "&gt;")
    .replaceAll('"', "&quot;")
    .replaceAll("'", "&#039;");
}

function getRiskClass(severity) {
  if (severity === "CRITICAL") {
    return "critical";
  }

  if (severity === "HIGH") {
    return "high";
  }

  if (severity === "MEDIUM") {
    return "medium";
  }

  return "low";
}

function getChartColor(label) {
  return severityColors[label] || categoryColors[label] || "#33D6C5";
}

function makeCountMap(results, key) {
  return results.reduce((counts, item) => {
    const label = item[key];
    counts[label] = (counts[label] || 0) + item.affectedCount;
    return counts;
  }, {});
}

function getMatchedLines(rawText, errorCode) {
  return rawText
    .split(/\r?\n/)
    .filter((line) => line.includes(errorCode))
    .map((line) => line.trim())
    .filter(Boolean);
}

function analyzeLogs(rawText) {
  return allErrorRules
    .map((rule) => {
      const matchedLines = getMatchedLines(rawText, rule.errorCode);

      if (matchedLines.length === 0) {
        return null;
      }

      return {
        id: 0,
        severity: rule.severity,
        category: rule.category,
        categoryLabel: rule.categoryLabel,
        errorCode: rule.errorCode,
        summary: rule.summary,
        affectedCount: matchedLines.length,
        action: rule.action || rule.defaultAction,
        rawText: matchedLines[0].slice(0, 140)
      };
    })
    .filter(Boolean)
    .map((item, index) => ({
      ...item,
      id: index + 1
    }));
}

function buildAiPrompt(rawText) {
  return `
아래 SecureX 기술 VOC와 에러 로그를 분석해서 구조화된 JSON 배열만 반환하세요.
마크다운 코드블록, 설명 문장, 주석, 추가 텍스트는 절대 포함하지 마세요.
응답은 반드시 [ 로 시작하고 ] 로 끝나는 JSON 배열이어야 합니다.

반환 JSON 배열 형식:
[
  {
    "id": 1,
    "severity": "HIGH",
    "category": "AUTH",
    "categoryLabel": "인증/접근 제어",
    "errorCode": "AUTH_FAIL",
    "summary": "인증 실패 발생",
    "affectedCount": 1,
    "action": "인증 로그 확인",
    "rawText": "원본 로그 일부"
  }
]

허용 category와 categoryLabel:
- AUTH: 인증/접근 제어
- ENDPOINT: 단말/에이전트
- POLICY: 정책/설정
- NETWORK: 네트워크/연결
- WEB: 웹/CWP/차단
- EDR: 위협 탐지/대응
- SYSTEM: 시스템/서버

허용 severity:
- CRITICAL
- HIGH
- MEDIUM
- LOW

기준 에러 코드:
${allErrorRules.map((rule) => `- ${rule.errorCode}: ${rule.category}, ${rule.categoryLabel}, ${rule.severity}`).join("\n")}

원문:
${rawText}
`.trim();
}

function extractResponseText(data) {
  if (data.output_text) {
    return data.output_text;
  }

  return (data.output || [])
    .flatMap((item) => item.content || [])
    .map((content) => content.text || "")
    .join("")
    .trim();
}

function parseAiResults(text) {
  if (!text || text.trim().length === 0) {
    throw new Error("AI 응답이 비어 있습니다.");
  }

  const withoutCodeBlock = text
    .replace(/```json/gi, "")
    .replace(/```/g, "")
    .trim();
  const jsonStart = withoutCodeBlock.indexOf("[");
  const jsonEnd = withoutCodeBlock.lastIndexOf("]");
  const cleanedText = jsonStart >= 0 && jsonEnd >= jsonStart
    ? withoutCodeBlock.slice(jsonStart, jsonEnd + 1)
    : withoutCodeBlock;

  const parsed = JSON.parse(cleanedText);

  if (!Array.isArray(parsed)) {
    throw new Error("AI 응답이 배열 형식이 아닙니다.");
  }

  return parsed.map((item, index) => ({
    id: Number(item.id) || index + 1,
    severity: ["CRITICAL", "HIGH", "MEDIUM", "LOW"].includes(item.severity) ? item.severity : "LOW",
    category: item.category || "SYSTEM",
    categoryLabel: item.categoryLabel || classificationRules[item.category]?.label || "시스템/서버",
    errorCode: item.errorCode || "UNKNOWN",
    summary: item.summary || "AI 분석 결과",
    affectedCount: Number(item.affectedCount) || 1,
    action: item.action || "상세 로그를 확인하세요.",
    rawText: item.rawText || ""
  }));
}

function getApiErrorMessage(status) {
  if (status === 401) {
    return "API Key가 유효하지 않습니다.";
  }

  if (status === 429) {
    return "API 호출 한도를 초과했습니다. 잠시 후 다시 시도해 주세요.";
  }

  if (status >= 500) {
    return "OpenAI 서버 오류입니다. 잠시 후 다시 시도해 주세요.";
  }

  return "분석 중 문제가 발생했습니다. 입력값과 API Key를 확인해 주세요.";
}

async function runAiAnalysis(rawText) {
  const apiKey = localStorage.getItem(apiKeyStorageName);

  if (!apiKey) {
    tableStatus.textContent = "API Key를 먼저 저장하세요.";
    apiKeyStatus.textContent = "API Key 없음";
    analysisNotice.textContent = "AI 분석 실행에는 저장된 API Key가 필요합니다.";
    return;
  }

  tableStatus.textContent = "AI 분석 중입니다...";
  analysisNotice.textContent = "AI 분석 중입니다...";
  aiAnalyzeBtn.disabled = true;
  localAnalyzeBtn.disabled = true;

  try {
    const response = await fetch("https://api.openai.com/v1/responses", {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        Authorization: `Bearer ${apiKey}`
      },
      body: JSON.stringify({
        model: MODEL_NAME,
        input: buildAiPrompt(rawText),
        temperature: 0.2
      })
    });

    if (!response.ok) {
      const apiError = new Error(getApiErrorMessage(response.status));
      apiError.status = response.status;
      throw apiError;
    }

    const data = await response.json();
    let analysisResults;

    try {
      analysisResults = parseAiResults(extractResponseText(data));
    } catch {
      tableStatus.textContent = "AI 응답을 표 형식으로 변환하지 못했습니다. 다시 시도해 주세요.";
      analysisNotice.textContent = "AI 응답을 표 형식으로 변환하지 못했습니다. 다시 시도해 주세요.";
      return;
    }

    applyAnalysisResults(analysisResults);

    if (analysisResults.length === 0) {
      tableStatus.textContent = "분석 결과가 없습니다.";
      analysisNotice.textContent = "AI 분석 결과가 비어 있습니다.";
      return;
    }

    tableStatus.textContent = "AI 분석 결과 표시 중";
    analysisNotice.textContent = "OpenAI API를 사용한 AI 분석 결과입니다.";
  } catch (error) {
    const errorMessage = error.status
      ? getApiErrorMessage(error.status)
      : "분석 중 문제가 발생했습니다. 입력값과 API Key를 확인해 주세요.";
    tableStatus.textContent = errorMessage;
    analysisNotice.textContent = errorMessage;
  } finally {
    aiAnalyzeBtn.disabled = false;
    localAnalyzeBtn.disabled = false;
  }
}

function destroyCharts() {
  if (riskChartInstance) {
    riskChartInstance.destroy();
    riskChartInstance = null;
  }

  if (categoryChartInstance) {
    categoryChartInstance.destroy();
    categoryChartInstance = null;
  }

  riskChartWrap.classList.remove("has-chart");
  categoryChartWrap.classList.remove("has-chart");
}

function setChartEmptyMessage(message) {
  riskChartWrap.querySelector(".chart-empty-message").textContent = message;
  categoryChartWrap.querySelector(".chart-empty-message").textContent = message;
}

function getChartTextColor() {
  return "#E5F0FF";
}

function renderRiskChart(counts) {
  const labels = ["CRITICAL", "HIGH", "MEDIUM", "LOW"].filter((label) => counts[label]);
  const data = labels.map((label) => counts[label]);

  riskChartInstance = new Chart(riskChart, {
    type: "doughnut",
    data: {
      labels,
      datasets: [
        {
          data,
          backgroundColor: labels.map((label) => getChartColor(label)),
          borderColor: "#101B2D",
          borderWidth: 3,
          hoverOffset: 8
        }
      ]
    },
    options: {
      responsive: true,
      maintainAspectRatio: false,
      cutout: "62%",
      plugins: {
        legend: {
          position: "right",
          labels: {
            color: getChartTextColor(),
            boxWidth: 14,
            boxHeight: 14,
            font: {
              family: "'Segoe UI', 'Malgun Gothic', sans-serif",
              weight: "700"
            }
          }
        }
      }
    }
  });
}

function renderCategoryChart(counts) {
  const labels = Object.keys(counts);
  const data = labels.map((label) => counts[label]);

  categoryChartInstance = new Chart(categoryChart, {
    type: "bar",
    data: {
      labels,
      datasets: [
        {
          label: "발생 건수",
          data,
          backgroundColor: labels.map((label) => getChartColor(label)),
          borderColor: labels.map((label) => getChartColor(label)),
          borderWidth: 1,
          borderRadius: 6,
          barThickness: 22
        }
      ]
    },
    options: {
      indexAxis: "y",
      responsive: true,
      maintainAspectRatio: false,
      plugins: {
        legend: {
          labels: {
            color: getChartTextColor(),
            font: {
              family: "'Segoe UI', 'Malgun Gothic', sans-serif",
              weight: "700"
            }
          }
        }
      },
      scales: {
        x: {
          beginAtZero: true,
          ticks: {
            precision: 0,
            color: getChartTextColor()
          },
          grid: {
            color: "rgba(157, 176, 200, 0.16)"
          }
        },
        y: {
          ticks: {
            color: getChartTextColor(),
            font: {
              weight: "700"
            }
          },
          grid: {
            color: "rgba(157, 176, 200, 0.08)"
          }
        }
      }
    }
  });
}

function renderCharts(results) {
  destroyCharts();

  if (results.length === 0) {
    setChartEmptyMessage("분석 실행 후 차트가 표시됩니다.");
    return;
  }

  if (typeof Chart === "undefined") {
    setChartEmptyMessage("Chart.js를 불러오지 못했습니다. 인터넷 연결을 확인하세요.");
    return;
  }

  renderRiskChart(makeCountMap(results, "severity"));
  renderCategoryChart(makeCountMap(results, "category"));
  riskChartWrap.classList.add("has-chart");
  categoryChartWrap.classList.add("has-chart");
}

function renderTable(results) {
  if (results.length === 0) {
    resultTableBody.innerHTML = `
      <tr class="empty-row">
        <td colspan="6">분석 결과가 없습니다.</td>
      </tr>
    `;
    tableStatus.textContent = "분석 결과가 없습니다.";
    return;
  }

  resultTableBody.innerHTML = results
    .map((item) => `
      <tr>
        <td>${item.id}</td>
        <td><span class="badge ${getRiskClass(item.severity)}">${escapeHtml(item.severity)}</span></td>
        <td>${escapeHtml(item.category)}<br><small>${escapeHtml(item.categoryLabel)}</small></td>
        <td>${escapeHtml(item.errorCode)}</td>
        <td>${escapeHtml(item.summary)}<br><small>발생 ${item.affectedCount}건</small></td>
        <td>${escapeHtml(item.action)}<br><small>${escapeHtml(item.rawText)}</small></td>
      </tr>
    `)
    .join("");

  tableStatus.textContent = "키워드 분석 결과 표시 중";
}

function resetDashboard() {
  rawInput.value = "";
  applyAnalysisResults([]);
  analysisNotice.textContent = "분석 방식을 선택하세요.";
  tableStatus.textContent = "분석 결과가 없습니다.";
}

function updateApiKeyStatus() {
  const savedKey = localStorage.getItem(apiKeyStorageName);
  apiKeyStatus.textContent = savedKey ? "API Key 저장됨" : "API Key 없음";
  apiKeyInput.value = "";
}

async function copyTextToClipboard(text) {
  if (navigator.clipboard) {
    try {
      await navigator.clipboard.writeText(text);
      return;
    } catch {
      // 브라우저 권한이나 file:// 실행 환경에 따라 기본 클립보드 API가 막힐 수 있습니다.
    }
  }

  const copyArea = document.createElement("textarea");
  copyArea.value = text;
  copyArea.style.position = "fixed";
  copyArea.style.left = "-9999px";
  document.body.appendChild(copyArea);
  copyArea.select();
  const copied = document.execCommand("copy");
  copyArea.remove();

  if (!copied) {
    throw new Error("클립보드 복사 실패");
  }
}

loadSampleBtn.addEventListener("click", () => {
  rawInput.value = sampleText;
  rawInput.focus();
});

localAnalyzeBtn.addEventListener("click", () => {
  if (rawInput.value.trim().length === 0) {
    showInputRequiredMessage();
    return;
  }

  const analysisResults = analyzeLogs(rawInput.value);

  applyAnalysisResults(analysisResults);
  tableStatus.textContent = "API를 사용하지 않는 데모 분석입니다.";
  analysisNotice.textContent = "API를 사용하지 않는 데모 분석입니다.";

  if (analysisResults.length === 0) {
    tableStatus.textContent = "분석 결과가 없습니다.";
    analysisNotice.textContent = "API를 사용하지 않는 데모 분석입니다. 분류 기준에 맞는 에러 코드가 없습니다.";
  }
});

aiAnalyzeBtn.addEventListener("click", () => {
  if (rawInput.value.trim().length === 0) {
    showInputRequiredMessage();
    return;
  }

  runAiAnalysis(rawInput.value);
});

saveApiKeyBtn.addEventListener("click", () => {
  const apiKey = apiKeyInput.value.trim();

  if (!apiKey) {
    apiKeyStatus.textContent = "저장할 API Key를 입력하세요.";
    apiKeyInput.focus();
    return;
  }

  localStorage.setItem(apiKeyStorageName, apiKey);
  updateApiKeyStatus();
});

deleteApiKeyBtn.addEventListener("click", () => {
  localStorage.removeItem(apiKeyStorageName);
  updateApiKeyStatus();
});

copyJsonBtn.addEventListener("click", async () => {
  if (latestAnalysisResults.length === 0) {
    tableStatus.textContent = "분석 결과가 없습니다.";
    return;
  }

  const jsonText = JSON.stringify(latestAnalysisResults, null, 2);

  try {
    await copyTextToClipboard(jsonText);
    tableStatus.textContent = "분석 결과 JSON을 복사했습니다.";
  } catch {
    tableStatus.textContent = "JSON 복사에 실패했습니다. 브라우저 권한을 확인해 주세요.";
  }
});

resetBtn.addEventListener("click", resetDashboard);

resetDashboard();
updateApiKeyStatus();
