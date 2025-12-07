// Auth types
export interface User {
  id: string;
  username: string;
  email: string;
  full_name?: string;
  is_active: boolean;
  is_superuser: boolean;
  last_login?: string;
  created_at: string;
}

export interface LoginCredentials {
  username: string;
  password: string;
}

export interface AuthResponse {
  access_token: string;
  token_type: string;
  expires_in: number;
  refresh_token?: string;
  user: User;
}

export interface RegisterData {
  username: string;
  email: string;
  password: string;
  full_name?: string;
}

// Traffic types
export interface TrafficLog {
  id: string;
  timestamp: string;
  interface: string;
  src_ip: string;
  src_port?: number;
  dst_ip: string;
  dst_port?: number;
  protocol: string;
  packet_size?: number;
  payload_size?: number;
  is_anomaly: boolean;
  anomaly_score?: number;
  anomaly_type?: string;
  confidence?: number;
  user_id?: string;
  created_at: string;
}

export interface TrafficStats {
  total_packets: number;
  total_bytes: number;
  packets_per_second: number;
  bytes_per_second: number;
  unique_sources: number;
  unique_destinations: number;
  protocols: Record<string, number>;
  top_sources: Array<{
    ip: string;
    count: number;
    percentage: number;
  }>;
  top_destinations: Array<{
    ip: string;
    count: number;
    percentage: number;
  }>;
  anomalies_detected: number;
  time_range: {
    start_time: string;
    end_time: string;
    duration_seconds: number;
  };
}

export interface TrafficAnalysisRequest {
  page?: number;
  size?: number;
  start_time?: string;
  end_time?: string;
  interface?: string;
  protocol?: string;
  src_ip?: string;
  dst_ip?: string;
  anomaly_only?: boolean;
}

// Alert types
export type AlertSeverity = 'low' | 'medium' | 'high' | 'critical';
export type AlertStatus = 'new' | 'acknowledged' | 'investigating' | 'resolved' | 'false_positive';

export interface Alert {
  id: string;
  title: string;
  description: string;
  severity: AlertSeverity;
  status: AlertStatus;
  category?: string;
  source_ip?: string;
  target_ip?: string;
  affected_interface?: string;
  confidence?: number;
  affected_systems?: string[];
  recommended_actions?: string;
  raw_data?: any;
  evidence?: any;
  first_seen: string;
  last_seen?: string;
  acknowledged_at?: string;
  resolved_at?: string;
  assigned_to_user_id?: string;
  created_by_user_id?: string;
  created_at: string;
}

export interface AlertSummary {
  total_count: number;
  critical_count: number;
  high_count: number;
  new_count: number;
  last_alert_time?: string;
  top_sources: Array<{
    ip: string;
    count: number;
  }>;
  categories: Array<{
    category: string;
    count: number;
  }>;
}

// Network interface types
export interface NetworkInterface {
  id: string;
  name: string;
  description?: string;
  is_active: boolean;
  is_monitoring: boolean;
  ip_address?: string;
  mac_address?: string;
  interface_type?: string;
  packets_captured: number;
  bytes_captured: number;
  anomalies_detected: number;
  alerts_generated: number;
  cpu_usage?: number;
  memory_usage?: number;
  packet_loss_rate?: number;
  capture_filter?: string;
  buffer_size: number;
  last_capture_start?: string;
  last_capture_stop?: string;
  created_at: string;
}

export interface InterfaceStatus {
  name: string;
  is_up: boolean;
  is_running: boolean;
  mtu?: number;
  speed?: number;
  addresses: string[];
}

// System log types
export type LogLevel = 'debug' | 'info' | 'warning' | 'error' | 'critical';
export type LogSource = 'application' | 'network' | 'security' | 'system' | 'user';

export interface SystemLog {
  id: string;
  level: LogLevel;
  source: LogSource;
  message: string;
  component?: string;
  user_id?: string;
  session_id?: string;
  context?: any;
  exception?: string;
  stack_trace?: string;
  created_at: string;
}

// ML analysis types
export interface AnomalyDetectionRequest {
  features: Record<string, any>;
  model_name?: string;
  threshold?: number;
}

export interface AnomalyDetectionResult {
  is_anomaly: boolean;
  anomaly_score: number;
  confidence: number;
  anomaly_type?: string;
  model_name: string;
  model_version: string;
  processing_time_ms: number;
  features_used: string[];
}

export interface ModelInfo {
  name: string;
  version: string;
  type: string;
  accuracy?: number;
  precision?: number;
  recall?: number;
  f1_score?: number;
  last_trained: string;
  training_samples: number;
  features: string[];
  is_active: boolean;
}

// Common types
export interface PaginatedResponse<T> {
  items: T[];
  total: number;
  page: number;
  size: number;
  pages: number;
  has_next: boolean;
  has_prev: boolean;
}

export interface ApiError {
  detail: string;
  error_code?: string;
  timestamp: string;
}

// WebSocket types
export interface WebSocketMessage {
  type: 'traffic_update' | 'alert' | 'system_log' | 'heartbeat';
  data: any;
  timestamp: string;
}

// Chart data types
export interface ChartDataPoint {
  timestamp: string;
  value: number;
  label?: string;
}

export interface TimeSeriesData {
  timestamp: string;
  packets: number;
  bytes: number;
  anomalies: number;
  anomaly_rate: number;
}