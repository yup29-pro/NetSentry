import React from 'react';
import { 
  ShieldAlert, 
  Activity, 
  Wifi, 
  Search, 
  Sliders, 
  FileCode,
  Radio
} from 'lucide-react';

interface NavbarProps {
  activeTab: string;
  setActiveTab: (tab: string) => void;
  isCapturing: boolean;
  onToggleCapture: () => void;
  unreadAlertsCount: number;
}

export const Navbar: React.FC<NavbarProps> = ({
  activeTab,
  setActiveTab,
  isCapturing,
  onToggleCapture,
  unreadAlertsCount
}) => {
  const navItems = [
    { id: 'overview', label: 'SOC Overview', icon: Activity },
    { id: 'live', label: 'Live Packets', icon: Wifi },
    { id: 'threats', label: 'Threat Detections', icon: ShieldAlert, badge: unreadAlertsCount },
    { id: 'investigation', label: 'IP Investigation', icon: Search },
    { id: 'pcap', label: 'PCAP Analysis', icon: FileCode },
    { id: 'settings', label: 'Engine Settings', icon: Sliders },
  ];

  return (
    <header className="bg-slate-900/90 backdrop-blur border-b border-slate-800 sticky top-0 z-50 px-6 py-3">
      <div className="max-w-7xl mx-auto flex items-center justify-between">
        
        {/* Brand */}
        <div className="flex items-center space-x-3 cursor-pointer" onClick={() => setActiveTab('overview')}>
          <div className="w-9 h-9 rounded-lg bg-cyan-500/10 border border-cyan-500/30 flex items-center justify-center text-cyan-400">
            <Radio className="w-5 h-5 animate-pulse" />
          </div>
          <div>
            <div className="flex items-center space-x-2">
              <span className="font-bold tracking-wider text-lg text-slate-100">NET<span className="text-cyan-400">SENTRY</span></span>
              <span className="text-[10px] bg-cyan-950/80 border border-cyan-800 text-cyan-300 px-1.5 py-0.5 rounded font-mono">NIDS v1.0</span>
            </div>
            <p className="text-[11px] text-slate-400 tracking-wide font-mono">Intelligent Network Intrusion Detection</p>
          </div>
        </div>

        {/* Navigation Tabs */}
        <nav className="flex items-center space-x-1">
          {navItems.map((item) => {
            const Icon = item.icon;
            const isActive = activeTab === item.id;
            return (
              <button
                key={item.id}
                onClick={() => setActiveTab(item.id)}
                className={`relative flex items-center space-x-2 px-3.5 py-2 rounded-md text-xs font-medium transition-all ${
                  isActive 
                    ? 'bg-cyan-500/15 text-cyan-300 border border-cyan-500/30 shadow-[0_0_12px_rgba(6,182,212,0.15)]' 
                    : 'text-slate-400 hover:text-slate-200 hover:bg-slate-800/60'
                }`}
              >
                <Icon className={`w-4 h-4 ${isActive ? 'text-cyan-400' : 'text-slate-400'}`} />
                <span>{item.label}</span>
                {item.badge !== undefined && item.badge > 0 && (
                  <span className="ml-1.5 px-1.5 py-0.2 rounded-full text-[10px] font-bold bg-rose-600 text-white animate-pulse">
                    {item.badge}
                  </span>
                )}
              </button>
            );
          })}
        </nav>

        {/* Global Live Capture Control */}
        <div className="flex items-center space-x-3">
          <div className="flex items-center space-x-2 mr-2">
            <span className={`w-2.5 h-2.5 rounded-full ${isCapturing ? 'bg-emerald-400 shadow-[0_0_8px_#34d399]' : 'bg-slate-500'}`} />
            <span className="text-xs font-mono uppercase tracking-wider text-slate-300">
              {isCapturing ? 'ENGINE ACTIVE' : 'ENGINE IDLE'}
            </span>
          </div>

          <button
            onClick={onToggleCapture}
            className={`px-4 py-1.5 rounded text-xs font-semibold uppercase tracking-wider transition-all flex items-center space-x-1.5 ${
              isCapturing
                ? 'bg-rose-600/20 text-rose-300 border border-rose-500/40 hover:bg-rose-600/30'
                : 'bg-emerald-600/20 text-emerald-300 border border-emerald-500/40 hover:bg-emerald-600/30'
            }`}
          >
            <span>{isCapturing ? 'Stop Capture' : 'Start Capture'}</span>
          </button>
        </div>

      </div>
    </header>
  );
};
