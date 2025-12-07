import { apiClient } from './apiClient';
import { NetworkInterface, InterfaceStatus, InterfaceStatistics, PaginatedResponse } from '../types';

export const networkService = {
  // Network interfaces
  getNetworkInterfaces: async (): Promise<NetworkInterface[]> => {
    const response = await apiClient.get<NetworkInterface[]>('/interfaces');
    return response.data;
  },

  getNetworkInterface: async (id: string): Promise<NetworkInterface> => {
    const response = await apiClient.get<NetworkInterface>(`/interfaces/${id}`);
    return response.data;
  },

  createNetworkInterface: async (data: Omit<NetworkInterface, 'id' | 'created_at'>): Promise<NetworkInterface> => {
    const response = await apiClient.post<NetworkInterface>('/interfaces', data);
    return response.data;
  },

  updateNetworkInterface: async (id: string, data: Partial<NetworkInterface>): Promise<NetworkInterface> => {
    const response = await apiClient.put<NetworkInterface>(`/interfaces/${id}`, data);
    return response.data;
  },

  deleteNetworkInterface: async (id: string): Promise<void> => {
    await apiClient.delete(`/interfaces/${id}`);
  },

  // Interface status and statistics
  getInterfaceStatus: async (interface: string): Promise<InterfaceStatus> => {
    const response = await apiClient.get<InterfaceStatus>('/interfaces/status', { 
      params: { interface } 
    });
    return response.data;
  },

  getInterfaceStatistics: async (interface: string): Promise<InterfaceStatistics> => {
    const response = await apiClient.get<InterfaceStatistics>('/interfaces/statistics', { 
      params: { interface } 
    });
    return response.data;
  },

  getAvailableInterfaces: async (): Promise<InterfaceStatus[]> => {
    const response = await apiClient.get<InterfaceStatus[]>('/interfaces/available');
    return response.data;
  },
};