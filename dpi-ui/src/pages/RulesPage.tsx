import { useState, useEffect } from "react";
import { fetchApi } from "@/lib/api";
import { 
  Table, 
  TableBody, 
  TableCell, 
  TableHead, 
  TableHeader, 
  TableRow 
} from "@/components/ui/table";
import { Button } from "@/components/ui/button";
import { Badge } from "@/components/ui/badge";
import { 
  Dialog, 
  DialogContent, 
  DialogHeader, 
  DialogTitle, 
  DialogTrigger,
  DialogFooter,
} from "@/components/ui/dialog";
import { Input } from "@/components/ui/input";
import { 
  Select, 
  SelectContent, 
  SelectItem, 
  SelectTrigger, 
  SelectValue 
} from "@/components/ui/select";
import { Trash2, Plus, Power, PowerOff } from "lucide-react";

type Rule = {
  id: number;
  name: string;
  type: string;
  action: string;
  value: string;
  enabled: boolean;
  hitCount: number;
  priority: number;
};

export function RulesPage() {
  const [rules, setRules] = useState<Rule[]>([]);
  const [loading, setLoading] = useState(true);
  
  const [dialogOpen, setDialogOpen] = useState(false);
  const [submitting, setSubmitting] = useState(false);
  const [newRule, setNewRule] = useState({
    name: "",
    type: "BLOCK_DOMAIN",
    value: "",
    action: "BLOCK",
    priority: 100
  });

  const loadRules = async () => {
    try {
      const data = await fetchApi("/rules");
      setRules(data);
    } catch (e: any) {
      console.error("Failed to load rules", e);
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    loadRules();
  }, []);

  const toggleRule = async (id: number) => {
    try {
      await fetchApi(`/rules/${id}/toggle`, { method: "PATCH" });
      await loadRules();
    } catch (e: any) {
      console.error("Failed to toggle rule", e);
      alert(e?.message || "Failed to toggle rule");
    }
  };

  const deleteRule = async (id: number) => {
    if (!window.confirm("Are you sure you want to delete this rule?")) return;
    try {
      await fetchApi(`/rules/${id}`, { method: "DELETE" });
      await loadRules();
    } catch (e: any) {
      console.error("Failed to delete rule", e);
      alert(e?.message || "Failed to delete rule");
    }
  };

  const handleCreateRule = async (e?: React.FormEvent) => {
    if (e) e.preventDefault();
    
    if (!newRule.name.trim()) {
      alert("Please enter a rule name.");
      return;
    }
    if (!newRule.value.trim()) {
      alert("Please enter a target value (e.g. youtube.com, 192.168.1.1, YOUTUBE).");
      return;
    }

    setSubmitting(true);
    try {
      await fetchApi("/rules", {
        method: "POST",
        body: JSON.stringify(newRule)
      });
      setDialogOpen(false);
      setNewRule({
        name: "",
        type: "BLOCK_DOMAIN",
        value: "",
        action: "BLOCK",
        priority: 100
      });
      await loadRules();
    } catch (err: any) {
      console.error("Failed to create rule", err);
      alert(err?.message || "Failed to create rule");
    } finally {
      setSubmitting(false);
    }
  };

  return (
    <div className="space-y-6">
      <div className="flex justify-between items-center">
        <div>
          <h2 className="text-3xl font-bold tracking-tight">Firewall Rules</h2>
          <p className="text-muted-foreground">
            Manage your packet inspection and blocking rules.
          </p>
        </div>
        <Dialog open={dialogOpen} onOpenChange={setDialogOpen}>
          <DialogTrigger asChild>
            <Button>
              <Plus className="w-4 h-4 mr-2" />
              Add Rule
            </Button>
          </DialogTrigger>
          <DialogContent>
            <DialogHeader>
              <DialogTitle>Create Firewall Rule</DialogTitle>
            </DialogHeader>
            <form onSubmit={handleCreateRule}>
              <div className="space-y-4 py-4">
                <div className="space-y-2">
                  <label className="text-sm font-medium">Rule Name</label>
                  <Input 
                    placeholder="e.g., Block YouTube" 
                    value={newRule.name} 
                    onChange={e => setNewRule({...newRule, name: e.target.value})} 
                    required
                  />
                </div>
                <div className="grid grid-cols-2 gap-4">
                  <div className="space-y-2">
                    <label className="text-sm font-medium">Type</label>
                    <Select value={newRule.type} onValueChange={v => setNewRule({...newRule, type: v})}>
                      <SelectTrigger><SelectValue /></SelectTrigger>
                      <SelectContent>
                        <SelectItem value="BLOCK_DOMAIN">Block Domain</SelectItem>
                        <SelectItem value="BLOCK_APP">Block Application</SelectItem>
                        <SelectItem value="BLOCK_IP">Block IP</SelectItem>
                        <SelectItem value="BLOCK_CIDR">Block CIDR</SelectItem>
                        <SelectItem value="BLOCK_PORT">Block Port</SelectItem>
                        <SelectItem value="BLOCK_PROTOCOL">Block Protocol</SelectItem>
                        <SelectItem value="ALLOW_DOMAIN">Allow Domain</SelectItem>
                        <SelectItem value="ALLOW_APP">Allow Application</SelectItem>
                        <SelectItem value="ALLOW_IP">Allow IP</SelectItem>
                        <SelectItem value="ALLOW_PORT">Allow Port</SelectItem>
                      </SelectContent>
                    </Select>
                  </div>
                  <div className="space-y-2">
                    <label className="text-sm font-medium">Action</label>
                    <Select value={newRule.action} onValueChange={v => setNewRule({...newRule, action: v})}>
                      <SelectTrigger><SelectValue /></SelectTrigger>
                      <SelectContent>
                        <SelectItem value="BLOCK">Drop (BLOCK)</SelectItem>
                        <SelectItem value="ALLOW">Pass (ALLOW)</SelectItem>
                      </SelectContent>
                    </Select>
                  </div>
                </div>
                <div className="space-y-2">
                  <label className="text-sm font-medium">Target</label>
                  <Input 
                    placeholder="e.g., youtube.com or YOUTUBE or 192.168.1.1" 
                    value={newRule.value} 
                    onChange={e => setNewRule({...newRule, value: e.target.value})} 
                    required
                  />
                </div>
              </div>
              <DialogFooter>
                <Button type="button" variant="outline" onClick={() => setDialogOpen(false)}>Cancel</Button>
                <Button type="submit" disabled={submitting}>
                  {submitting ? "Creating..." : "Create Rule"}
                </Button>
              </DialogFooter>
            </form>
          </DialogContent>
        </Dialog>
      </div>

      <div className="rounded-md border bg-card">
        <Table>
          <TableHeader>
            <TableRow>
              <TableHead className="w-12">Status</TableHead>
              <TableHead>Name</TableHead>
              <TableHead>Type</TableHead>
              <TableHead>Target</TableHead>
              <TableHead>Action</TableHead>
              <TableHead className="text-right">Hits</TableHead>
              <TableHead className="w-24 text-right">Actions</TableHead>
            </TableRow>
          </TableHeader>
          <TableBody>
            {loading ? (
              <TableRow>
                <TableCell colSpan={7} className="text-center py-6 text-muted-foreground">
                  Loading rules...
                </TableCell>
              </TableRow>
            ) : rules.length === 0 ? (
              <TableRow>
                <TableCell colSpan={7} className="text-center py-6 text-muted-foreground">
                  No rules found. Add one to get started.
                </TableCell>
              </TableRow>
            ) : (
              rules.map((rule) => (
                <TableRow key={rule.id}>
                  <TableCell>
                    <Button 
                      variant="ghost" 
                      size="icon" 
                      onClick={() => toggleRule(rule.id)}
                      className={rule.enabled ? "text-emerald-500" : "text-muted-foreground"}
                    >
                      {rule.enabled ? <Power className="w-4 h-4" /> : <PowerOff className="w-4 h-4" />}
                    </Button>
                  </TableCell>
                  <TableCell className="font-medium">{rule.name}</TableCell>
                  <TableCell>
                    <Badge variant="outline">{rule.type}</Badge>
                  </TableCell>
                  <TableCell className="font-mono text-sm">{rule.value}</TableCell>
                  <TableCell>
                    <Badge variant={rule.action === "BLOCK" ? "destructive" : "default"}>
                      {rule.action}
                    </Badge>
                  </TableCell>
                  <TableCell className="text-right">{rule.hitCount.toLocaleString()}</TableCell>
                  <TableCell className="text-right">
                    <Button variant="ghost" size="icon" onClick={() => deleteRule(rule.id)}>
                      <Trash2 className="w-4 h-4 text-destructive" />
                    </Button>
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
