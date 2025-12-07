import { apiClient } from './apiClient';
import { Alert, AlertSummary, PaginatedResponse, AlertSeverity, AlertStatus } from '../types';

export const alertService = {
  // Alert management
  getAlerts: async (params: {
    page?: number;
    size?: number;
    status?: AlertStatus;
    severity?: AlertSeverity;
    category?: string;
    source_ip?: string;
    start_date?: string;
    end_date?: string;
  } = {}): Promise<PaginatedResponse<Alert>> => {
    const response = await apiClient.get<PaginatedResponse<Alert>>('/alerts', { params });
    return response.data;
  },

  getAlert: async (id: string): Promise<Alert> => {
    const response = await apiClient.get<Alert>(`/alerts/${id}`);
    return response.data;
  },

  createAlert: async (data: Omit<Alert, 'id' | 'created_at' | 'status'>): Promise<Alert> => {
    const response = await apiClient.post<Alert>('/alerts', data);
    return response.data;
  },

  updateAlert: async (id: string, data: Partial<Alert>): Promise<Alert> => {
    const response = await apiClient.put<Alert>(`/alerts/${id}`, data);
    return response.data;
  },

  deleteAlert: async (id: string): Promise<void> => {
    await apiClient.delete(`/alerts/${id}`);
  },

  acknowledgeAlert: async (id: string): Promise<void> => {
    await apiClient.post(`/alerts/${id}/acknowledge`);
  },

  resolveAlert: async (id: string): Promise<void> => {
    await apiClient.post(`/alerts/${id}/resolve`);
  },

  // Alert statistics and summaries
  getAlertSummary: async (): Promise<AlertSummary> => {
    const response = await apiClient.get<AlertSummary>('/alerts/summary');
    return response.data;
  },

  getAlertStatistics: async (params: {
    start_date?: string;
    end_date?: string;
  } = {}): Promise<any> => {
    const response = await apiClient.get('/alerts/statistics', { params });
    return response.data;
  },
};