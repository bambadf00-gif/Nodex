import { useCallback } from "react";
import {
  downloadReport,
  getReports,
  testReport,
} from "../src/api";
import type { ReportInfo } from "../features/settings/types";
import { isReportInfo } from "../features/settings/validators";

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}


export function useReports(token: string) {
  const loadReports = useCallback(async (): Promise<ReportInfo[]> => {
    const bearerToken = token.trim();
    if (!bearerToken) return [];
    const { response, body } = await getReports(bearerToken);
    if (!response.ok || !isRecord(body) || !Array.isArray(body.reports)) {
      throw new Error("Impossible de charger les rapports.");
    }
    return body.reports.filter(isReportInfo);
  }, [token]);

  const testDailyReport = useCallback(async (): Promise<boolean> => {
    const bearerToken = token.trim();
    if (!bearerToken) return false;
    const { response } = await testReport(bearerToken);
    return response.ok;
  }, [token]);

  const downloadDailyReport = useCallback(
    async (reportDate: string): Promise<void> => {
      const blob = await downloadReport(reportDate);
      const url = window.URL.createObjectURL(blob);
      const anchor = document.createElement("a");
      anchor.href = url;
      anchor.download = `nodex-rapport-${reportDate}.pdf`;
      anchor.click();
      window.URL.revokeObjectURL(url);
    },
    [],
  );

  return { loadReports, testDailyReport, downloadDailyReport };
}
