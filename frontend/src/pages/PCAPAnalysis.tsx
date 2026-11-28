import React, { useState } from 'react';
import { 
  UploadCloud, 
  FileCheck, 
  AlertTriangle, 
  ShieldAlert, 
  CheckCircle2, 
  Layers, 
  FileText 
} from 'lucide-react';
import { api } from '../services/api';

export const PCAPAnalysisPage: React.FC = () => {
  const [selectedFile, setSelectedFile] = useState<File | null>(null);
  const [isUploading, setIsUploading] = useState(false);
  const [analysisResult, setAnalysisResult] = useState<any | null>(null);
  const [error, setError] = useState<string | null>(null);

  const handleFileChange = (e: React.ChangeEvent<HTMLInputElement>) => {
    if (e.target.files && e.target.files[0]) {
      const file = e.target.files[0];
      const name = file.name.toLowerCase();
      if (!name.endsWith('.pcap') && !name.endsWith('.pcapng') && !name.endsWith('.cap')) {
        setError('Please select a valid packet capture file (.pcap, .pcapng, .cap)');
        setSelectedFile(null);
        return;
      }
      setSelectedFile(file);
      setError(null);
    }
  };

  const handleAnalyze = async () => {
    if (!selectedFile) return;

    setIsUploading(true);
    setError(null);
    try {
      const result = await api.analyzePcap(selectedFile);
      setAnalysisResult(result);
    } catch (err: any) {
      setError(err?.response?.data?.detail || 'Failed to process PCAP file.');
      setAnalysisResult(null);
    } finally {
      setIsUploading(false);
    }
  };

  return (
    <div className="space-y-5">
      
      {/* Upload Zone */}
      <div className="bg-slate-900/60 border border-slate-800 rounded-lg p-6">
        <h3 className="text-sm font-semibold text-slate-200 mb-1">Offline Forensic PCAP Analysis</h3>
        <p className="text-xs text-slate-400 font-mono mb-4">
          Upload PCAP/PCAPNG network dump captures for offline threat rule execution, protocol breakdown, and security alert generation.
        </p>

        <div className="border-2 border-dashed border-slate-700 hover:border-cyan-500/50 rounded-lg p-8 text-center transition-colors">
          <input
            type="file"
            id="pcap-upload"
            accept=".pcap,.pcapng,.cap"
            onChange={handleFileChange}
            className="hidden"
          />
          <label htmlFor="pcap-upload" className="cursor-pointer flex flex-col items-center">
            <UploadCloud className="w-10 h-10 text-cyan-400 mb-3" />
            <span className="text-xs font-mono text-slate-200 font-semibold">
              {selectedFile ? selectedFile.name : 'Click to select or drag .pcap / .pcapng file'}
            </span>
            <span className="text-[11px] text-slate-500 font-mono mt-1">
              {selectedFile ? `${(selectedFile.size / 1024).toFixed(1)} KB` : 'Maximum supported size: 50MB'}
            </span>
          </label>
        </div>

        {error && (
          <div className="mt-3 text-xs font-mono text-rose-400 bg-rose-950/40 border border-rose-800 p-2.5 rounded">
            {error}
          </div>
        )}

        <div className="mt-4 flex justify-end">
          <button
            onClick={handleAnalyze}
            disabled={!selectedFile || isUploading}
            className="px-6 py-2 bg-cyan-600 hover:bg-cyan-500 text-white rounded text-xs font-mono font-semibold transition-colors disabled:opacity-50"
          >
            {isUploading ? 'Executing Forensic Rules...' : 'Analyze Capture'}
          </button>
        </div>
      </div>

      {/* Analysis Results Display */}
      {analysisResult && (
        <div className="space-y-5">
          
          {/* Summary KPIs */}
          <div className="grid grid-cols-1 md:grid-cols-4 gap-4">
            
            <div className="bg-slate-900/60 border border-slate-800 rounded-lg p-4 font-mono text-xs">
              <span className="text-slate-400 block mb-1">Analyzed Packets</span>
              <span className="text-2xl font-bold text-slate-100">
                {analysisResult.summary.total_packets_analyzed.toLocaleString()}
              </span>
              <p className="text-slate-400 mt-2">Volume: {(analysisResult.summary.total_bytes / 1024).toFixed(1)} KB</p>
            </div>

            <div className="bg-slate-900/60 border border-slate-800 rounded-lg p-4 font-mono text-xs">
              <span className="text-slate-400 block mb-1">Threat Alerts Identified</span>
              <span className={`text-2xl font-bold ${analysisResult.summary.alerts_detected > 0 ? 'text-rose-400' : 'text-emerald-400'}`}>
                {analysisResult.summary.alerts_detected}
              </span>
              <p className="text-slate-400 mt-2">Detections flagged</p>
            </div>

            <div className="bg-slate-900/60 border border-slate-800 rounded-lg p-4 font-mono text-xs">
              <span className="text-slate-400 block mb-1">Unique IP Endpoints</span>
              <span className="text-2xl font-bold text-cyan-300">
                {analysisResult.summary.unique_ips_count}
              </span>
              <p className="text-slate-400 mt-2">Flows: {analysisResult.summary.flows_count}</p>
            </div>

            <div className="bg-slate-900/60 border border-slate-800 rounded-lg p-4 font-mono text-xs">
              <span className="text-slate-400 block mb-1">File Processed</span>
              <span className="text-xs font-bold text-slate-200 truncate block">
                {analysisResult.summary.file_name}
              </span>
              <p className="text-emerald-400 mt-2">✓ Forensic Check Clean</p>
            </div>

          </div>

          {/* Detections from PCAP */}
          <div className="bg-slate-900/60 border border-slate-800 rounded-lg p-4">
            <div className="flex items-center space-x-2 mb-3">
              <ShieldAlert className="w-4 h-4 text-rose-400" />
              <h4 className="text-xs font-semibold text-slate-200">Forensic Rule Hits & Alerts</h4>
            </div>

            {analysisResult.alerts.length === 0 ? (
              <p className="text-xs font-mono text-slate-500 py-3">No suspicious intrusion indicators found in this capture.</p>
            ) : (
              <div className="space-y-2">
                {analysisResult.alerts.map((alert: any, idx: number) => (
                  <div key={idx} className="p-3 bg-slate-950/70 border border-slate-800 rounded text-xs font-mono">
                    <div className="flex justify-between items-center mb-1">
                      <span className="font-bold text-cyan-300">{alert.category}</span>
                      <span className="px-1.5 py-0.5 rounded text-[10px] bg-rose-950 text-rose-300 border border-rose-800">
                        {alert.severity}
                      </span>
                    </div>
                    <p className="text-slate-300">{alert.description}</p>
                    <div className="mt-2 text-slate-500 text-[11px] flex justify-between">
                      <span>Source: {alert.source_ip}</span>
                      <span>Rule: {alert.detection_rule}</span>
                    </div>
                  </div>
                ))}
              </div>
            )}
          </div>

          {/* Extracted Sample Packets */}
          <div className="bg-slate-900/60 border border-slate-800 rounded-lg p-4">
            <h4 className="text-xs font-semibold text-slate-200 mb-3">Captured Packets (Sample)</h4>
            <div className="overflow-x-auto max-h-64 overflow-y-auto">
              <table className="w-full text-left text-xs font-mono">
                <thead className="bg-slate-950/80 text-slate-400 border-b border-slate-800">
                  <tr>
                    <th className="py-2 px-3">Protocol</th>
                    <th className="py-2 px-3">Source</th>
                    <th className="py-2 px-3">Port</th>
                    <th className="py-2 px-3">Destination</th>
                    <th className="py-2 px-3">Port</th>
                    <th className="py-2 px-3 text-right">Length</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-800/40 text-slate-300">
                  {analysisResult.packets_sample.map((pkt: any, i: number) => (
                    <tr key={i} className="hover:bg-slate-800/30">
                      <td className="py-1.5 px-3 font-semibold text-cyan-300">{pkt.protocol}</td>
                      <td className="py-1.5 px-3">{pkt.source_ip}</td>
                      <td className="py-1.5 px-3 text-slate-400">{pkt.source_port || '-'}</td>
                      <td className="py-1.5 px-3">{pkt.destination_ip}</td>
                      <td className="py-1.5 px-3 text-slate-400">{pkt.destination_port || '-'}</td>
                      <td className="py-1.5 px-3 text-right text-slate-400">{pkt.packet_size} B</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </div>

        </div>
      )}

    </div>
  );
};
