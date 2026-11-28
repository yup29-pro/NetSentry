import { useState, useEffect, useRef } from 'react';
import { NetworkPacket, SecurityAlert } from '../types';

interface UseSocketReturn {
  isConnected: boolean;
  latestPacket: NetworkPacket | null;
  newAlerts: SecurityAlert[];
  clearNewAlerts: () => void;
}

export function useWebSocketMonitor(): UseSocketReturn {
  const [isConnected, setIsConnected] = useState(false);
  const [latestPacket, setLatestPacket] = useState<NetworkPacket | null>(null);
  const [newAlerts, setNewAlerts] = useState<SecurityAlert[]>([]);
  const wsRef = useRef<WebSocket | null>(null);

  useEffect(() => {
    let reconnectTimeout: any;

    const connect = () => {
      try {
        const ws = new WebSocket('ws://localhost:8000/ws/monitor');
        wsRef.current = ws;

        ws.onopen = () => {
          setIsConnected(true);
        };

        ws.onmessage = (event) => {
          try {
            const data = JSON.parse(event.data);
            if (data.type === 'packet') {
              setLatestPacket(data.packet);
              if (data.alerts && data.alerts.length > 0) {
                setNewAlerts(prev => [...data.alerts, ...prev].slice(0, 50));
              }
            }
          } catch (e) {
            console.error('Error parsing WS message', e);
          }
        };

        ws.onclose = () => {
          setIsConnected(false);
          // Try reconnecting after 3 seconds
          reconnectTimeout = setTimeout(connect, 3000);
        };

        ws.onerror = () => {
          ws.close();
        };
      } catch (err) {
        reconnectTimeout = setTimeout(connect, 3000);
      }
    };

    connect();

    return () => {
      clearTimeout(reconnectTimeout);
      if (wsRef.current) {
        wsRef.current.close();
      }
    };
  }, []);

  const clearNewAlerts = () => setNewAlerts([]);

  return { isConnected, latestPacket, newAlerts, clearNewAlerts };
}
