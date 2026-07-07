using System.Collections.ObjectModel;
using System.ComponentModel;
using System.IO;
using System.Text.Json;
using System.Windows;
using System.Windows.Controls;
using MeruDevTools.Host;
using Microsoft.Win32;

namespace MeruDevTools.Gui.Wpf;

/// <summary>
/// Simple / Expert shell over the meru_host C-ABI (via <see cref="MeruClient"/>).
/// All platform work goes through the managed bridge; this window never touches
/// an engine directly.
/// </summary>
public partial class MainWindow : Window
{
    private readonly ObservableCollection<StageRow> _stages = new();
    private readonly ObservableCollection<TestRow> _testResults = new();
    private List<EngineInfo> _engines = new();
    private IDisposable? _events;

    public MainWindow()
    {
        InitializeComponent();
        StagesGrid.ItemsSource = _stages;
        TestResultsGrid.ItemsSource = _testResults;
        Loaded += OnLoaded;
        Closed += (_, _) => _events?.Dispose();
    }

    private void OnLoaded(object sender, RoutedEventArgs e)
    {
        try
        {
            var ver = MeruClient.Version();
            HostVersionText.Text = "host " + ver;
            SessionLog.Info($"MainWindow loaded; meru_host version {ver}.");
            _events = MeruClient.Subscribe(OnPlatformEvent);
            OnDefaultStages(this, e);
            RefreshHostInfo();
        }
        catch (Exception ex)
        {
            HostVersionText.Text = "host unavailable";
            SessionLog.Error("meru_host unreachable: " + ex.Message);
            AppendExpertLog("Failed to reach meru_host: " + ex.Message);
        }
    }

    // ----------------------------- shared -----------------------------

    private void OnBrowse(object sender, RoutedEventArgs e)
    {
        var dlg = new OpenFileDialog
        {
            Title = "Select target assembly",
            Filter = "Managed assemblies (*.exe;*.dll)|*.exe;*.dll|All files (*.*)|*.*",
        };
        if (dlg.ShowDialog() == true)
        {
            SimpleTargetBox.Text = dlg.FileName;
            ExpertTargetBox.Text = dlg.FileName;
            ProvTargetBox.Text = dlg.FileName;
            TestTargetBox.Text = dlg.FileName;
        }
    }

    private static Dictionary<string, string> ParseParams(string? text)
    {
        var map = new Dictionary<string, string>();
        if (string.IsNullOrWhiteSpace(text))
        {
            return map;
        }
        foreach (var pair in text.Split(';', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries))
        {
            var kv = pair.Split('=', 2);
            map[kv[0].Trim()] = kv.Length > 1 ? kv[1].Trim() : "";
        }
        return map;
    }

    // ----------------------------- Simple -----------------------------

    private async void OnRunSimple(object sender, RoutedEventArgs e)
    {
        var target = SimpleTargetBox.Text?.Trim();
        if (string.IsNullOrEmpty(target) || !File.Exists(target))
        {
            SimpleStatus.Text = "Pick an existing target file first.";
            return;
        }

        SessionLog.Action($"Simple run: target={target}");
        SetBusy(true);
        SimpleStatus.Text = "Running default pipeline…";
        ArtifactsList.Items.Clear();
        SimpleLog.Clear();
        try
        {
            // Null pipeline => host default (identify -> run -> analyze -> report).
            var result = await Task.Run(() =>
            {
                var opened = MeruClient.OpenCase(new CaseConfig { TargetPath = target });
                return MeruClient.RunPipeline(new RunRequest { CaseId = opened.Id });
            });

            ResultVerdict.Text = $"Verdict: {result.Report.Verdict}   (score {result.Report.Score:0.00})";
            ResultStages.Text = "Stages: " + string.Join(" → ", result.StagesRun);
            foreach (var a in result.Artifacts)
            {
                ArtifactsList.Items.Add($"[{a.Kind}] {a.Path}  ({a.Size} bytes, {a.Engine})");
            }
            SimpleLog.Text = result.Log;
            if (!string.IsNullOrEmpty(result.Error))
            {
                SimpleLog.AppendText(Environment.NewLine + "ERROR: " + result.Error);
            }
            SimpleStatus.Text = $"Done — {result.StagesRun.Count} stage(s), {result.Artifacts.Count} artifact(s).";
            SessionLog.Info($"Simple run done: verdict={result.Report.Verdict} score={result.Report.Score:0.00} artifacts={result.Artifacts.Count}");
        }
        catch (Exception ex)
        {
            SimpleStatus.Text = "Failed: " + ex.Message;
            SessionLog.Error("Simple run failed: " + ex.Message);
        }
        finally
        {
            SetBusy(false);
        }
    }

    // ----------------------------- Expert -----------------------------

    private void OnRefresh(object sender, RoutedEventArgs e) => RefreshHostInfo();

    private void RefreshHostInfo()
    {
        try
        {
            var caps = MeruClient.Caps();
            CapsText.Text =
                $"{caps.Os} / {caps.Arch} / {caps.CpuVendor}\n" +
                $"VT-x={caps.Vmx}  EPT/NPT={caps.EptOrNpt}  IPT={caps.IntelPt}\n" +
                $"WSB={caps.WindowsSandbox}  Sandboxie={caps.Sandboxie}  Hyper-V={caps.HypervPresent}";
            _engines = MeruClient.Engines();
            EnginesGrid.ItemsSource = _engines;
            var providers = MeruClient.Providers();
            ProvidersGrid.ItemsSource = providers;

            // Populate the selectable engine / provider drop-downs (available first).
            var prevEngine = EngineCombo.SelectedItem as string;
            EngineCombo.ItemsSource = _engines
                .OrderByDescending(en => en.Available)
                .Select(en => en.Name)
                .ToList();
            EngineCombo.SelectedItem = prevEngine is not null && _engines.Any(en => en.Name == prevEngine)
                ? prevEngine
                : EngineCombo.Items.Count > 0 ? EngineCombo.Items[0] : null;

            var prevProvider = ProviderCombo.SelectedItem as string;
            var providerNames = new List<string> { "(auto)" };
            providerNames.AddRange(providers.OrderByDescending(p => p.Available).Select(p => p.Kind));
            ProviderCombo.ItemsSource = providerNames;
            ProviderCombo.SelectedItem = prevProvider is not null && providerNames.Contains(prevProvider)
                ? prevProvider
                : "(auto)";
        }
        catch (Exception ex)
        {
            AppendExpertLog("Refresh failed: " + ex.Message);
        }
    }

    private void OnEngineComboChanged(object sender, SelectionChangedEventArgs e)
    {
        if (EngineCombo.SelectedItem is not string name)
        {
            return;
        }
        var info = _engines.FirstOrDefault(en => en.Name == name);
        var ops = info?.Capabilities ?? new List<string>();
        OpCombo.ItemsSource = ops;
        OpCombo.SelectedItem = ops.Count > 0 ? ops[0] : null;
        if (ops.Count == 0)
        {
            OpCombo.Text = "run";
        }
    }

    private void OnEngineRowActivated(object sender, System.Windows.Input.MouseButtonEventArgs e)
    {
        if (EnginesGrid.SelectedItem is EngineInfo en)
        {
            EngineCombo.SelectedItem = en.Name;
            OnAddStage(sender, e);
        }
    }

    private void OnProviderRowActivated(object sender, System.Windows.Input.MouseButtonEventArgs e)
    {
        if (ProvidersGrid.SelectedItem is ProviderInfo p)
        {
            ProviderCombo.SelectedItem = p.Kind;
        }
    }

    private void OnClearStages(object sender, RoutedEventArgs e) => _stages.Clear();

    private void OnAddStage(object sender, RoutedEventArgs e)
    {
        var engine = (EngineCombo.SelectedItem as string)?.Trim();
        if (string.IsNullOrEmpty(engine))
        {
            engine = "identify";
        }
        var op = OpCombo.Text?.Trim();
        if (string.IsNullOrEmpty(op))
        {
            op = "scan";
        }
        _stages.Add(new StageRow { Engine = engine, Op = op, Params = "" });
    }

    private void OnRemoveStage(object sender, RoutedEventArgs e)
    {
        if (StagesGrid.SelectedItem is StageRow row)
        {
            _stages.Remove(row);
        }
        else if (_stages.Count > 0)
        {
            _stages.RemoveAt(_stages.Count - 1);
        }
    }

    private void OnDefaultStages(object sender, RoutedEventArgs e)
    {
        _stages.Clear();
        _stages.Add(new StageRow { Engine = "identify", Op = "scan", Params = "" });
        _stages.Add(new StageRow { Engine = "unprotect", Op = "run", Params = "" });
        _stages.Add(new StageRow { Engine = "analysis", Op = "analyze", Params = "" });
        _stages.Add(new StageRow { Engine = "report", Op = "report", Params = "" });
    }

    private async void OnRunExpert(object sender, RoutedEventArgs e)
    {
        var target = ExpertTargetBox.Text?.Trim();
        if (string.IsNullOrEmpty(target) || !File.Exists(target))
        {
            AppendExpertLog("Pick an existing target file first.");
            return;
        }

        var pipeline = new Pipeline
        {
            Stages = _stages.Select(s => new Stage
            {
                Engine = s.Engine?.Trim() ?? "",
                Op = s.Op?.Trim() ?? "",
                Params = ParseParams(s.Params),
            }).ToList(),
        };
        var request = new RunRequest
        {
            Pipeline = pipeline.Stages.Count > 0 ? pipeline : null,
            BlockNetwork = BlockNetChk.IsChecked == true,
            Features = new RunFeatures { DotnetIl = DotnetIlChk.IsChecked == true },
            Provider = ProviderCombo.SelectedItem is string pv && pv != "(auto)" && !string.IsNullOrWhiteSpace(pv)
                ? pv
                : null,
        };

        SessionLog.Action($"Expert run: target={target}; stages={string.Join(",", pipeline.Stages.Select(s => s.Engine + ":" + s.Op))}");
        SetBusy(true);
        AppendExpertLog($"--- run {DateTime.Now:HH:mm:ss} : {Path.GetFileName(target)} ---");
        try
        {
            var result = await Task.Run(() =>
            {
                var opened = MeruClient.OpenCase(new CaseConfig { TargetPath = target });
                request.CaseId = opened.Id;
                return MeruClient.RunPipeline(request);
            });
            AppendExpertLog("stages: " + string.Join(" → ", result.StagesRun));
            AppendExpertLog($"verdict: {result.Report.Verdict} (score {result.Report.Score:0.00})");
            foreach (var a in result.Artifacts)
            {
                AppendExpertLog($"  artifact [{a.Kind}] {a.Path}");
            }
            if (!string.IsNullOrEmpty(result.Log))
            {
                AppendExpertLog(result.Log);
            }
            if (!string.IsNullOrEmpty(result.Error))
            {
                AppendExpertLog("ERROR: " + result.Error);
            }
        }
        catch (Exception ex)
        {
            AppendExpertLog("Failed: " + ex.Message);
        }
        finally
        {
            SetBusy(false);
        }
    }

    // ----------------------------- Provenance (D3) -----------------------------

    private async void OnRunProvenance(object sender, RoutedEventArgs e)
    {
        var target = ProvTargetBox.Text?.Trim();
        if (string.IsNullOrEmpty(target) || !File.Exists(target))
        {
            ProvSummary.Text = "Pick an existing target file first.";
            return;
        }

        SessionLog.Action($"Provenance unwrap: target={target}");
        SetBusy(true);
        ProvTree.Items.Clear();
        ProvSummary.Text = "Unwrapping…";
        try
        {
            var pipeline = new Pipeline
            {
                Stages = new List<Stage>
                {
                    new Stage { Engine = "provenance", Op = "unwrap", Params = new Dictionary<string, string>() },
                },
            };
            var result = await Task.Run(() =>
            {
                var opened = MeruClient.OpenCase(new CaseConfig { TargetPath = target });
                return MeruClient.RunPipeline(new RunRequest { CaseId = opened.Id, Pipeline = pipeline });
            });

            var report = result.Artifacts.LastOrDefault(a =>
                string.Equals(a.Engine, "provenance", StringComparison.OrdinalIgnoreCase) &&
                a.Path.EndsWith(".json", StringComparison.OrdinalIgnoreCase))
                ?? result.Artifacts.LastOrDefault(a =>
                    string.Equals(a.Engine, "provenance", StringComparison.OrdinalIgnoreCase));

            if (report is null || !File.Exists(report.Path))
            {
                ProvSummary.Text = "No provenance report produced.\n" + (result.Error ?? "");
                return;
            }
            BuildProvenanceTree(File.ReadAllText(report.Path));
        }
        catch (Exception ex)
        {
            ProvSummary.Text = "Failed: " + ex.Message;
        }
        finally
        {
            SetBusy(false);
        }
    }

    private void BuildProvenanceTree(string json)
    {
        ProvTree.Items.Clear();
        using var doc = JsonDocument.Parse(json);
        var root = doc.RootElement;
        if (!root.TryGetProperty("nodes", out var nodes) || nodes.ValueKind != JsonValueKind.Array)
        {
            ProvSummary.Text = "Report has no node tree.";
            return;
        }

        var items = new Dictionary<int, TreeViewItem>();
        var parentOf = new Dictionary<int, int?>();
        foreach (var n in nodes.EnumerateArray())
        {
            int id = n.GetProperty("id").GetInt32();
            int? parent = n.TryGetProperty("parent", out var p) && p.ValueKind == JsonValueKind.Number
                ? p.GetInt32()
                : null;
            string kind = n.TryGetProperty("kind", out var k) ? k.ToString() : "?";
            string label = n.TryGetProperty("label", out var l) ? l.GetString() ?? "" : "";
            long size = n.TryGetProperty("size", out var s) && s.ValueKind == JsonValueKind.Number ? s.GetInt64() : 0;
            string sha = n.TryGetProperty("sha256", out var h) ? h.GetString() ?? "" : "";
            string shortSha = sha.Length >= 12 ? sha[..12] : sha;

            items[id] = new TreeViewItem
            {
                Header = $"[{kind}] {label}  ({size} B, {shortSha})",
                IsExpanded = true,
            };
            parentOf[id] = parent;
        }

        foreach (var (id, item) in items)
        {
            if (parentOf[id] is int pid && items.TryGetValue(pid, out var parentItem))
            {
                parentItem.Items.Add(item);
            }
            else
            {
                ProvTree.Items.Add(item);
            }
        }

        string stop = root.TryGetProperty("stop_reason", out var sr) ? sr.ToString() : "?";
        int maxDepth = root.TryGetProperty("max_depth", out var md) ? md.GetInt32() : 0;
        int dedup = root.TryGetProperty("dedup_hits", out var dh) ? dh.GetInt32() : 0;
        long ms = root.TryGetProperty("elapsed_millis", out var em) ? em.GetInt64() : 0;
        ProvSummary.Text =
            $"nodes: {items.Count}\nmax depth: {maxDepth}\nstop: {stop}\ndedup hits: {dedup}\nelapsed: {ms} ms";
    }

    // ----------------------------- MBA (D2) -----------------------------

    private async void OnRunMba(object sender, RoutedEventArgs e)
    {
        var expr = MbaExprBox.Text?.Trim();
        if (string.IsNullOrEmpty(expr))
        {
            MbaMetrics.Text = "Enter an S-expression first.";
            return;
        }

        SessionLog.Action($"MBA simplify: expr={expr}");
        SetBusy(true);
        MbaResult.Clear();
        MbaMetrics.Text = "Simplifying…";
        MbaLog.Clear();
        try
        {
            var pipeline = new Pipeline
            {
                Stages = new List<Stage>
                {
                    new Stage
                    {
                        Engine = "mba",
                        Op = "simplify",
                        Params = new Dictionary<string, string> { ["expr"] = expr },
                    },
                },
            };
            // The MBA engine has no file target; use the current executable as a
            // harmless placeholder path so the case opens.
            var target = Environment.ProcessPath ?? System.Reflection.Assembly.GetExecutingAssembly().Location;
            var result = await Task.Run(() =>
            {
                var opened = MeruClient.OpenCase(new CaseConfig { TargetPath = target });
                return MeruClient.RunPipeline(new RunRequest { CaseId = opened.Id, Pipeline = pipeline });
            });

            MbaLog.Text = result.Log ?? "";
            var report = result.Artifacts.LastOrDefault(a =>
                string.Equals(a.Engine, "mba", StringComparison.OrdinalIgnoreCase));
            if (report is not null && File.Exists(report.Path))
            {
                using var doc = JsonDocument.Parse(File.ReadAllText(report.Path));
                var r = doc.RootElement;
                MbaResult.Text = r.TryGetProperty("simplified", out var sv) ? sv.GetString() ?? "" : "";
                double reduction = r.TryGetProperty("reduction", out var rv) ? rv.GetDouble() : 0;
                int oc = r.TryGetProperty("original_cost", out var ov) ? ov.GetInt32() : 0;
                int sc = r.TryGetProperty("simplified_cost", out var scv) ? scv.GetInt32() : 0;
                MbaMetrics.Text = $"{oc} → {sc} nodes   (−{reduction * 100:0.0}%)";
            }
            else
            {
                MbaMetrics.Text = string.IsNullOrEmpty(result.Error) ? "No report produced." : result.Error;
            }
        }
        catch (Exception ex)
        {
            MbaMetrics.Text = "Failed: " + ex.Message;
        }
        finally
        {
            SetBusy(false);
        }
    }

    // ----------------------------- AI (neuro-symbolic, v11) -----------------------------

    private async void OnRunAiSimplify(object sender, RoutedEventArgs e)
    {
        var expr = AiExprBox.Text?.Trim();
        if (string.IsNullOrEmpty(expr))
        {
            AiMetrics.Text = "Enter an S-expression first.";
            return;
        }

        SessionLog.Action($"AI simplify: expr={expr}");
        SetBusy(true);
        AiResult.Clear();
        AiMetrics.Text = "Simplifying (neuro-symbolic)…";
        AiLog.Clear();
        try
        {
            var pipeline = new Pipeline
            {
                Stages = new List<Stage>
                {
                    new Stage
                    {
                        Engine = "ai",
                        Op = "simplify",
                        Params = new Dictionary<string, string> { ["expr"] = expr },
                    },
                },
            };
            var target = Environment.ProcessPath ?? System.Reflection.Assembly.GetExecutingAssembly().Location;
            var result = await Task.Run(() =>
            {
                var opened = MeruClient.OpenCase(new CaseConfig { TargetPath = target });
                return MeruClient.RunPipeline(new RunRequest { CaseId = opened.Id, Pipeline = pipeline });
            });

            AiLog.Text = result.Log ?? "";
            var report = result.Artifacts.LastOrDefault(a =>
                string.Equals(a.Engine, "ai", StringComparison.OrdinalIgnoreCase));
            if (report is not null && File.Exists(report.Path))
            {
                using var doc = JsonDocument.Parse(File.ReadAllText(report.Path));
                var r = doc.RootElement;
                AiResult.Text = r.TryGetProperty("output", out var ov) ? ov.GetString() ?? "" : "";
                bool egraph = r.TryGetProperty("egraph_sufficient", out var ev) && ev.GetBoolean();
                bool llmConsulted = r.TryGetProperty("llm_consulted", out var lc) && lc.GetBoolean();
                bool llmAccepted = r.TryGetProperty("llm_accepted", out var la) && la.GetBoolean();
                int oc = r.TryGetProperty("original_cost", out var oco) ? oco.GetInt32() : 0;
                int sc = r.TryGetProperty("simplified_cost", out var sco) ? sco.GetInt32() : 0;
                AiMetrics.Text = $"{oc} → {sc} nodes   egraph={egraph}   llm_consulted={llmConsulted}   llm_accepted={llmAccepted}";
            }
            else
            {
                AiMetrics.Text = string.IsNullOrEmpty(result.Error) ? "No report produced." : result.Error;
            }
        }
        catch (Exception ex)
        {
            AiMetrics.Text = "Failed: " + ex.Message;
        }
        finally
        {
            SetBusy(false);
        }
    }

    private async void OnRunAiDetectRings(object sender, RoutedEventArgs e)
    {
        SessionLog.Action("AI detect rings");
        SetBusy(true);
        AiLog.Clear();
        AiRingThreat.Text = "Ring −2/−3 threat: analysing…";
        try
        {
            var pipeline = new Pipeline
            {
                Stages = new List<Stage>
                {
                    new Stage
                    {
                        Engine = "ai",
                        Op = "detect_rings",
                        Params = new Dictionary<string, string>(),
                    },
                },
            };
            var target = Environment.ProcessPath ?? System.Reflection.Assembly.GetExecutingAssembly().Location;
            var result = await Task.Run(() =>
            {
                var opened = MeruClient.OpenCase(new CaseConfig { TargetPath = target });
                return MeruClient.RunPipeline(new RunRequest { CaseId = opened.Id, Pipeline = pipeline });
            });

            AiLog.Text = result.Log ?? "";
            var report = result.Artifacts.LastOrDefault(a =>
                string.Equals(a.Engine, "ai", StringComparison.OrdinalIgnoreCase));
            if (report is not null && File.Exists(report.Path))
            {
                using var doc = JsonDocument.Parse(File.ReadAllText(report.Path));
                var r = doc.RootElement;
                string overall = r.TryGetProperty("overall", out var ov) ? ov.GetString() ?? "None" : "None";
                string smm = r.TryGetProperty("smm", out var sm) && sm.TryGetProperty("level", out var sl)
                    ? sl.GetString() ?? "None" : "None";
                string me = r.TryGetProperty("me", out var mo) && mo.TryGetProperty("level", out var ml)
                    ? ml.GetString() ?? "None" : "None";
                AiRingThreat.Text = $"Ring −2/−3 threat: overall={overall}   (SMM={smm}, ME={me})";
            }
            else
            {
                AiRingThreat.Text = "Ring −2/−3 threat: " +
                    (string.IsNullOrEmpty(result.Error) ? "no report" : result.Error);
            }
        }
        catch (Exception ex)
        {
            AiRingThreat.Text = "Ring −2/−3 threat: failed — " + ex.Message;
        }
        finally
        {
            SetBusy(false);
        }
    }

    // ----------------------------- Runtime Unpack (D3.3) -----------------------------

    /// Resolve the target for the Runtime Unpack tab: prefer whatever the user
    /// browsed to (shared across tabs), else fall back to this process so the
    /// engines always have something to run against.
    private string RuntimeUnpackTarget()
    {
        var t = SimpleTargetBox.Text?.Trim();
        if (!string.IsNullOrEmpty(t) && File.Exists(t))
        {
            return t;
        }
        return Environment.ProcessPath
            ?? System.Reflection.Assembly.GetExecutingAssembly().Location;
    }

    /// Method A: autonomous IL harvester — drive the emulation engine to
    /// materialise lazily-decrypted method bodies (no human in the loop).
    private async void OnRunHarvest(object sender, RoutedEventArgs e)
    {
        var target = RuntimeUnpackTarget();
        SessionLog.Action($"Runtime unpack (harvest): target={target}");
        SetBusy(true);
        HarvestStatus.Text = "Harvesting (IL micro-emulator)…";
        RuntimeUnpackLog.Clear();
        try
        {
            var pipeline = new Pipeline
            {
                Stages = new List<Stage>
                {
                    new Stage
                    {
                        Engine = "emulation",
                        Op = "il_decrypt",
                        Params = new Dictionary<string, string>(),
                    },
                },
            };
            var result = await Task.Run(() =>
            {
                var opened = MeruClient.OpenCase(new CaseConfig { TargetPath = target });
                return MeruClient.RunPipeline(new RunRequest { CaseId = opened.Id, Pipeline = pipeline });
            });

            RuntimeUnpackLog.Text = result.Log ?? "";
            int regions = result.Artifacts.Count(a =>
                string.Equals(a.Engine, "emulation", StringComparison.OrdinalIgnoreCase));
            HarvestStatus.Text = string.IsNullOrEmpty(result.Error)
                ? $"OK — {regions} materialised region(s) archived. Fixpoint harvest ready; feed decoded IL bodies for full peel."
                : "Error: " + result.Error;
        }
        catch (Exception ex)
        {
            HarvestStatus.Text = "Failed: " + ex.Message;
        }
        finally
        {
            SetBusy(false);
        }
    }

    /// Method B: ring −1 forced unpack — let the protector self-decrypt under
    /// the VMM and lift clean pages via EPT/W^X. Degrades gracefully when the
    /// VMM/driver is not present (no VT-x on this host).
    private async void OnRunForcedUnpack(object sender, RoutedEventArgs e)
    {
        var target = RuntimeUnpackTarget();
        SessionLog.Action($"Runtime unpack (ring -1 forced): target={target}");
        SetBusy(true);
        ForcedUnpackStatus.Text = "Requesting VMM-backed forced unpack…";
        RuntimeUnpackLog.Clear();
        try
        {
            var pipeline = new Pipeline
            {
                Stages = new List<Stage>
                {
                    new Stage
                    {
                        Engine = "hypervisor",
                        Op = "forced_unpack",
                        Params = new Dictionary<string, string>(),
                    },
                },
            };
            var result = await Task.Run(() =>
            {
                var opened = MeruClient.OpenCase(new CaseConfig { TargetPath = target });
                return MeruClient.RunPipeline(new RunRequest { CaseId = opened.Id, Pipeline = pipeline });
            });

            RuntimeUnpackLog.Text = result.Log ?? "";
            int regions = result.Artifacts.Count(a =>
                string.Equals(a.Engine, "hypervisor", StringComparison.OrdinalIgnoreCase));
            if (!string.IsNullOrEmpty(result.Error))
            {
                // Expected on a host without VT-x + MeruKmon: report honestly.
                ForcedUnpackStatus.Text = "VMM unavailable — " + result.Error +
                    "  (requires Windows stend with VT-x + MeruKmon.sys).";
            }
            else
            {
                ForcedUnpackStatus.Text = $"OK — VMM active; {regions} W^X page(s) lifted to artifacts.";
            }
        }
        catch (Exception ex)
        {
            ForcedUnpackStatus.Text = "Failed: " + ex.Message;
        }
        finally
        {
            SetBusy(false);
        }
    }

    // ----------------------------- Test (run every module against a target) -----------------------------

    private async void OnRunAllTests(object sender, RoutedEventArgs e)
    {
        var target = TestTargetBox.Text?.Trim();
        if (string.IsNullOrEmpty(target) || !File.Exists(target))
        {
            TestSummary.Text = "Pick an existing target application first.";
            return;
        }

        SessionLog.Action($"Test run: target={target}");
        SetBusy(true);
        _testResults.Clear();
        TestLog.Clear();
        TestSummary.Text = "Running every module against the target…";
        try
        {
            var report = await Task.Run(() => MeruClient.SelftestTarget(target));

            foreach (var m in report.Modules)
            {
                _testResults.Add(new TestRow(m));
            }
            TestSummary.Text =
                $"{report.Modules.Count} module(s): {report.Pass} PASS · {report.Skip} SKIP · {report.Fail} FAIL   —   target: {Path.GetFileName(report.Target)}";

            var logPath = WriteTestLog(report);
            TestLog.Text = BuildTestLogText(report, logPath);
            TestLog.ScrollToEnd();
            SessionLog.Info($"Test run done: pass={report.Pass} skip={report.Skip} fail={report.Fail}; log={logPath}");
        }
        catch (Exception ex)
        {
            TestSummary.Text = "Failed: " + ex.Message;
            SessionLog.Error("Test run failed: " + ex.Message);
            TestLog.Text = ex.ToString();
        }
        finally
        {
            SetBusy(false);
        }
    }

    private void OnTestResultSelected(object sender, SelectionChangedEventArgs e)
    {
        if (TestResultsGrid.SelectedItem is not TestRow row)
        {
            return;
        }
        var sb = new System.Text.StringBuilder();
        sb.AppendLine($"[{row.StatusText}] {row.Engine}  (ring {row.Ring}, op {row.Op}, {row.ElapsedMs} ms, {row.Artifacts} artifact(s))");
        sb.AppendLine(row.Detail);
        if (!string.IsNullOrWhiteSpace(row.LogTail))
        {
            sb.AppendLine();
            sb.AppendLine("--- output tail ---");
            sb.Append(row.LogTail);
        }
        TestLog.Text = sb.ToString();
    }

    private static string BuildTestLogText(TargetSelftest report, string logPath)
    {
        var sb = new System.Text.StringBuilder();
        sb.AppendLine($"MeruDevTools module self-test");
        sb.AppendLine($"target : {report.Target}");
        sb.AppendLine($"summary: {report.Pass} PASS · {report.Skip} SKIP · {report.Fail} FAIL  ({report.Modules.Count} modules)");
        sb.AppendLine($"log    : {logPath}");
        sb.AppendLine(new string('-', 72));
        foreach (var m in report.Modules)
        {
            sb.AppendLine($"{m.Status.ToUpperInvariant(),-5} {m.Engine,-18} {m.Op,-10} {m.ElapsedMs,6} ms  {m.Detail}");
        }
        return sb.ToString();
    }

    private static string WriteTestLog(TargetSelftest report)
    {
        var dir = SessionLog.LogDirectory;
        Directory.CreateDirectory(dir);
        var path = Path.Combine(dir, $"meru-gui-test-{DateTime.Now:yyyyMMdd-HHmmss}.log");
        var sb = new System.Text.StringBuilder();
        sb.AppendLine($"MeruDevTools module self-test — {DateTime.Now:yyyy-MM-dd HH:mm:ss}");
        sb.AppendLine($"target : {report.Target}");
        sb.AppendLine($"summary: {report.Pass} PASS / {report.Skip} SKIP / {report.Fail} FAIL  ({report.Modules.Count} modules)");
        sb.AppendLine(new string('=', 72));
        foreach (var m in report.Modules)
        {
            sb.AppendLine();
            sb.AppendLine($"module   : {m.Engine}");
            sb.AppendLine($"ring/op  : {m.Ring} / {m.Op}");
            sb.AppendLine($"available: {m.Available}");
            sb.AppendLine($"status   : {m.Status.ToUpperInvariant()}");
            sb.AppendLine($"elapsed  : {m.ElapsedMs} ms");
            sb.AppendLine($"artifacts: {m.Artifacts}");
            sb.AppendLine($"detail   : {m.Detail}");
            if (!string.IsNullOrWhiteSpace(m.LogTail))
            {
                sb.AppendLine("output   :");
                foreach (var ln in m.LogTail.Split('\n'))
                {
                    sb.AppendLine("    " + ln.TrimEnd('\r'));
                }
            }
        }
        File.WriteAllText(path, sb.ToString());
        return path;
    }

    private void OnPlatformEvent(Event ev)
    {
        // Native publishing thread -> marshal onto the UI thread.
        Dispatcher.BeginInvoke(() => AppendExpertLog($"[evt] {ev.Kind} (ring {ev.Ring}, cpu {ev.Cpu})"));
    }

    // ----------------------------- helpers -----------------------------

    private void AppendExpertLog(string line)
    {
        ExpertLog.AppendText(line + Environment.NewLine);
        ExpertLog.ScrollToEnd();
    }

    private void SetBusy(bool busy)
    {
        SimpleRunBtn.IsEnabled = !busy;
        RunExpertBtn.IsEnabled = !busy;
        RunTestsBtn.IsEnabled = !busy;
        StatusText.Text = busy ? "Working…" : "Developer: meru_ii";
    }
}

/// <summary>Read-only row for the Test results grid (one per module).</summary>
public sealed class TestRow
{
    public TestRow(ModuleResult m)
    {
        Engine = m.Engine;
        Ring = m.Ring;
        Op = m.Op;
        Available = m.Available;
        Status = m.Status;
        Detail = m.Detail;
        ElapsedMs = m.ElapsedMs;
        Artifacts = m.Artifacts;
        LogTail = m.LogTail;
    }

    public string Engine { get; }
    public Ring Ring { get; }
    public string Op { get; }
    public bool Available { get; }
    public string Status { get; }
    public string StatusText => Status.ToUpperInvariant();
    public string Detail { get; }
    public ulong ElapsedMs { get; }
    public int Artifacts { get; }
    public string LogTail { get; }
}

/// <summary>Editable pipeline-stage row for the Expert grid.</summary>
public sealed class StageRow : INotifyPropertyChanged
{
    private string _engine = "";
    private string _op = "";
    private string _params = "";

    public string Engine { get => _engine; set { _engine = value; Raise(nameof(Engine)); } }
    public string Op { get => _op; set { _op = value; Raise(nameof(Op)); } }
    public string Params { get => _params; set { _params = value; Raise(nameof(Params)); } }

    public event PropertyChangedEventHandler? PropertyChanged;

    private void Raise(string name) => PropertyChanged?.Invoke(this, new PropertyChangedEventArgs(name));
}
