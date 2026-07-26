import { useState, useEffect, useRef } from "react";
import { WS_URL } from "@/lib/api";
import { 
  Table, 
  TableBody, 
  TableCell, 
  TableHead, 
  TableHeader, 
  TableRow 
} from "@/components/ui/table";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Play, Pause } from "lucide-react";

type LivePacket = {
  id: string;
  timestamp: string;
  protocol: string;
  srcIp: string;
  srcPort: number;
  dstIp: string;
  dstPort: number;
  action: "ALLOWED" | "BLOCKED";
  appProtocol: string;
  sni: string;
  ruleName: string;
};

export function TrafficPage() {
  const [packets, setPackets] = useState<LivePacket[]>([]);
  const [isPaused, setIsPaused] = useState(false);
  const wsRef = useRef<WebSocket | null>(null);
  
  useEffect(() => {
    // Only connect if not paused
    if (isPaused) {
      if (wsRef.current) {
        wsRef.current.close();
        wsRef.current = null;
      }
      return;
    }

    const ws = new WebSocket(WS_URL);
    wsRef.current = ws;
    
    ws.onmessage = (event) => {
      try {
        const data = JSON.parse(event.data);
        if (data.type === "LIVE_PACKET" || data.type === "PACKET_BLOCKED") {
          const packet: LivePacket = data.payload;
          setPackets(prev => {
            // Keep last 100 packets
            const newPackets = [packet, ...prev];
            if (newPackets.length > 100) return newPackets.slice(0, 100);
            return newPackets;
          });
        }
      } catch (e) {
        // Ignore parsing errors
      }
    };

    return () => {
      if (wsRef.current) {
        wsRef.current.close();
      }
    };
  }, [isPaused]);

  return (
    <div className="space-y-6">
      <div className="flex justify-between items-center">
        <div>
          <h2 className="text-3xl font-bold tracking-tight">Live Traffic</h2>
          <p className="text-muted-foreground">
            Real-time packet inspection feed from the WFP bridge.
          </p>
        </div>
        <div className="flex gap-2">
          {isPaused ? (
            <Button className="bg-emerald-600 hover:bg-emerald-700 text-white" onClick={() => setIsPaused(false)}>
              <Play className="w-4 h-4 mr-2" /> Resume Feed
            </Button>
          ) : (
            <Button variant="secondary" onClick={() => setIsPaused(true)}>
              <Pause className="w-4 h-4 mr-2" /> Pause Feed
            </Button>
          )}
          <Button variant="outline" onClick={() => setPackets([])}>Clear</Button>
        </div>
      </div>

      <div className="rounded-md border bg-card overflow-hidden">
        <Table>
          <TableHeader>
            <TableRow>
              <TableHead>Time</TableHead>
              <TableHead>Protocol</TableHead>
              <TableHead>Source</TableHead>
              <TableHead>Destination</TableHead>
              <TableHead>Application</TableHead>
              <TableHead>Action</TableHead>
            </TableRow>
          </TableHeader>
          <TableBody>
            {packets.length === 0 ? (
              <TableRow>
                <TableCell colSpan={6} className="text-center py-6 text-muted-foreground">
                  {isPaused ? "Feed paused." : "Waiting for packets..."}
                </TableCell>
              </TableRow>
            ) : (
              packets.map((p, i) => (
                <TableRow key={i} className={p.action === "BLOCKED" ? "bg-destructive/10" : ""}>
                  <TableCell className="text-muted-foreground text-sm font-mono">
                    {new Date(p.timestamp || Date.now()).toLocaleTimeString()}
                  </TableCell>
                  <TableCell>
                    <Badge variant="outline">{p.protocol}</Badge>
                  </TableCell>
                  <TableCell className="font-mono text-sm">{p.srcIp}:{p.srcPort}</TableCell>
                  <TableCell className="font-mono text-sm">{p.dstIp}:{p.dstPort}</TableCell>
                  <TableCell>
                    <div className="flex items-center gap-2">
                      <span className="font-medium">{p.appProtocol || "UNKNOWN"}</span>
                      {p.sni && <span className="text-xs text-muted-foreground">({p.sni})</span>}
                    </div>
                  </TableCell>
                  <TableCell>
                    <Badge variant={p.action === "BLOCKED" ? "destructive" : "default"}>
                      {p.action}
                    </Badge>
                  </TableCell>
                </TableRow>
              ))
            )}
          </TableBody>
        </Table>
      </div>
    </div>
  );
}
