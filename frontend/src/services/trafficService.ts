import { apiClient } from './apiClient';
import { 
  TrafficLog, 
  TrafficStats, 
  TrafficAnalysisRequest, 
  PaginatedResponse,
  AnomalyDetectionRequest,
  AnomalyDetectionResult 
} from '../types';

export const trafficService = {
  // Traffic logs
  getTrafficLogs: async (params: TrafficAnalysisRequest = {}): Promise<PaginatedResponse<TrafficLog>> => {
    const response = await apiClient.get<PaginatedResponse<TrafficLog>>('/traffic', {
      params
    });
    return response.data;
  },

  getTrafficLog: async (id: string): Promise<TrafficLog> => {
    const response = await apiClient.get<TrafficLog>(`/traffic/${id}`);
    return response.data;
  },

  getTrafficStats: async (params: { interface?: string; start_time?: string; end_time?: string } = {}): Promise<TrafficStats> => {
    const response = await apiClient.get<TrafficStats>('/traffic/stats', { params });
    return response.data;
  },

  getTrafficTrends: async (params: { interface?: string; hours?: number } = {}): Promise<any[]> => {
    const response = await apiClient.get<any[]>('/traffic/trends', { params });
    return response.data;
  },

  getAnomalyDetails: async (params: { 
    start_time?: string; 
    end_time?: string; 
    min_score?: number; 
    anomaly_type?: string 
  } = {}): Promise<any[]> => {
    const response = await apiClient.get<any[]>('/traffic/anomalies', { params });
    return response.data;
  },

  // Packet capture
  startPacketCapture: async (data: { interface: string; duration?: number; filter?: string; max_packets?: number }): Promise<{ capture_id: string }> => {
    const response = await apiClient.post<{ capture_id: string }>('/traffic/capture/start', data);
    return response.data;
  },

  stopPacketCapture: async (captureId: string): Promise<{ success: boolean }> => {
    const response = await apiClient.post<{ success: boolean }>(`/traffic/capture/stop`, { capture_id: captureId });
    return response.data;
  },

  getCaptureStats: async (interface: string): Promise<any> => {
    const response = await apiClient.get(`/traffic/capture/stats`, { params: { interface } });
    return response.data;
  },

  // ML Analysis
  detectAnomaly: async (request: AnomalyDetectionRequest): Promise<AnomalyDetectionResult> => {
    const response = await apiClient.post<AnomalyDetectionResult>('/ml/detect', request);
    return response.data;
  },
};