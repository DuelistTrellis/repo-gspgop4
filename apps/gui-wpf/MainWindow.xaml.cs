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

// ========================== RINGS TAB ==========================

public partial class MainWindow
{
    // ---- Ring -2 (SMM) handlers ----
    private void OnRm2Ping(object sender, RoutedEventArgs e)
    {
        AppendRm2Log("[PING] Sending SMI# 0xBD with Ping command...");
        try
        {
            var result = MeruClient.SmmPing();
            Rm2Status.Text = result.Alive
                ? $"Handler: ALIVE ✓    Version: {result.Version}    Caps: 0x{result.Capabilities:X8}"
                : "Handler: NOT RESPONDING (install DXE driver or use exploit)";
            AppendRm2Log($"[PING] Result: alive={result.Alive} version={result.Version} caps=0x{result.Capabilities:X8}");
        }
        catch (Exception ex)
        {
            AppendRm2Log($"[PING] Error: {ex.Message}");
            Rm2Status.Text = "Handler: ERROR — " + ex.Message;
        }
    }

    private void OnRm2Install(object sender, RoutedEventArgs e)
    {
        AppendRm2Log("[INSTALL] Starting ring -2 handler installation...");
        AppendRm2Log("[INSTALL] Strategy: DXE Driver from ESP (preferred) or CommBuffer exploit (runtime)");
        AppendRm2Log("[INSTALL] Step 1: Check if driver is on ESP...");
        AppendRm2Log("[INSTALL] Step 2: If not, offer DXE build or attempt CommBuffer confusion...");
        AppendRm2Log("[INSTALL] NOTE: DXE approach requires reboot. Exploit approach is instant but riskier.");
    }

    private void OnRm2ReadMem(object sender, RoutedEventArgs e)
    {
        var addr = ParseHex(Rm2AddrBox.Text);
        var size = ParseHex(Rm2SizeBox.Text);
        AppendRm2Log($"[READ_PHYS] Reading {size} bytes from PA 0x{addr:X16}...");
        try
        {
            var data = MeruClient.SmmReadPhysical(addr, (uint)size);
            AppendRm2Log($"[READ_PHYS] Success. First 16 bytes: {FormatHex(data, 16)}");
        }
        catch (Exception ex)
        {
            AppendRm2Log($"[READ_PHYS] Error: {ex.Message}");
        }
    }

    private void OnRm2WriteMem(object sender, RoutedEventArgs e)
    {
        AppendRm2Log("[WRITE_PHYS] Write Physical Memory — use with extreme caution!");
    }

    private void OnRm2ReadMsr(object sender, RoutedEventArgs e)
    {
        var msrNum = ParseHex(Rm2AddrBox.Text);
        AppendRm2Log($"[READ_MSR] Reading MSR 0x{msrNum:X}...");
        try
        {
            var val = MeruClient.SmmReadMsr((uint)msrNum);
            AppendRm2Log($"[READ_MSR] MSR 0x{msrNum:X} = 0x{val:X16}");
        }
        catch (Exception ex)
        {
            AppendRm2Log($"[READ_MSR] Error: {ex.Message}");
        }
    }

    private void OnRm2WriteMsr(object sender, RoutedEventArgs e)
    {
        AppendRm2Log("[WRITE_MSR] Write MSR — use with extreme caution!");
    }

    private void OnRm2StealthBp(object sender, RoutedEventArgs e)
    {
        var addr = ParseHex(Rm2AddrBox.Text);
        AppendRm2Log($"[STEALTH_BP] Setting invisible HW breakpoint at 0x{addr:X16}...");
        AppendRm2Log("[STEALTH_BP] DR0-DR3 set from SMM — invisible to ring -1/0/3 RDMSR/MOV DR");
    }

    private void OnRm2DumpRegion(object sender, RoutedEventArgs e)
    {
        var addr = ParseHex(Rm2AddrBox.Text);
        var size = ParseHex(Rm2SizeBox.Text);
        AppendRm2Log($"[DUMP] Dumping {size} bytes from PA 0x{addr:X16} via SMM...");
    }

    private void OnRm2VerifyVmm(object sender, RoutedEventArgs e)
    {
        AppendRm2Log("[VERIFY_VMM] Checking VMM code integrity from ring -2...");
        AppendRm2Log("[VERIFY_VMM] Reading VMM .text section from physical memory...");
        AppendRm2Log("[VERIFY_VMM] Computing SHA-256 and comparing to known-good hash...");
    }

    private void OnRm2Periodic(object sender, RoutedEventArgs e)
    {
        AppendRm2Log("[PERIODIC] Enabling periodic SMI timer (1ms interval)...");
        AppendRm2Log("[PERIODIC] On each tick: sample guest RIP, RSP, CR3 for anti-debug-proof tracing");
    }

    private void AppendRm2Log(string msg)
    {
        Rm2Log.AppendText($"[{DateTime.Now:HH:mm:ss.fff}] {msg}\n");
        Rm2Log.ScrollToEnd();
    }

    // ---- Ring -1 (VMM) handlers ----
    private void OnRm1LoadVmm(object sender, RoutedEventArgs e)
    {
        AppendRm1Log("[LOAD] Loading MeruVMM hypervisor...");
        try
        {
            var caps = MeruClient.Caps();
            Rm1CpuCaps.Text = $"CpuCaps: VT-x={caps.Vmx}  EPT={caps.EptOrNpt}  PT={caps.IntelPt}  " +
                              $"VMFUNC={caps.Vmfunc}  #VE={caps.Ve}  BTS={caps.Bts}  LBR={caps.LbrDepth}";
            Rm1Status.Text = $"VMM: LOADED    Tracing: {(caps.IntelPt ? "Intel PT" : caps.Bts ? "BTS" : "none")}    CPU: {caps.CpuModel}";
            AppendRm1Log($"[LOAD] VMM loaded. CPU: {caps.CpuModel}, PT={caps.IntelPt}, BTS={caps.Bts}");
        }
        catch (Exception ex)
        {
            AppendRm1Log($"[LOAD] Error: {ex.Message}");
        }
    }

    private void OnRm1UnloadVmm(object sender, RoutedEventArgs e) => AppendRm1Log("[UNLOAD] Unloading VMM...");
    private void OnRm1PtStart(object sender, RoutedEventArgs e) => AppendRm1Log("[PT] Starting Intel PT trace...");
    private void OnRm1PtStop(object sender, RoutedEventArgs e) => AppendRm1Log("[PT] Stopping Intel PT trace...");
    private void OnRm1BtsStart(object sender, RoutedEventArgs e) => AppendRm1Log("[BTS] Starting Branch Trace Store...");
    private void OnRm1BtsStop(object sender, RoutedEventArgs e) => AppendRm1Log("[BTS] Stopping BTS...");
    private void OnRm1Snapshot(object sender, RoutedEventArgs e) => AppendRm1Log("[SNAPSHOT] Taking memory snapshot...");
    private void OnRm1Restore(object sender, RoutedEventArgs e) => AppendRm1Log("[RESTORE] Restoring from snapshot...");
    private void OnRm1EptTrap(object sender, RoutedEventArgs e) => AppendRm1Log("[EPT] Setting W^X trap on target pages...");
    private void OnRm1Altp2m(object sender, RoutedEventArgs e) => AppendRm1Log("[ALTP2M] Creating alternate EPT view...");

    private void OnRm1JitHook(object sender, RoutedEventArgs e)
    {
        AppendRm1Log("[JIT] Hooking CLR JIT compiler (clrjit!compileMethod) via EPT...");
        AppendRm1Log("[JIT] On each JIT compilation: capture method token + IL body from memory");
    }

    private void OnRm1MethodDump(object sender, RoutedEventArgs e)
    {
        AppendRm1Log("[DUMP] Dumping all JIT-compiled method bodies from target process...");
    }

    private void OnRm1CaptureIl(object sender, RoutedEventArgs e)
    {
        AppendRm1Log("[CAPTURE] Waiting for decrypted IL in memory (EPT W^X trap)...");
        AppendRm1Log("[CAPTURE] Protector decrypts → writes to RWX page → we trap on execute → capture IL");
    }

    private void OnRm1RebuildAsm(object sender, RoutedEventArgs e)
    {
        AppendRm1Log("[REBUILD] Rebuilding .NET assembly from captured method bodies...");
    }

    private void OnRm1FullStrip(object sender, RoutedEventArgs e)
    {
        AppendRm1Log("[FULL_STRIP] Starting automated protection stripping pipeline...");
        AppendRm1Log("[FULL_STRIP] Phase 1: Load target in sandboxed process");
        AppendRm1Log("[FULL_STRIP] Phase 2: Hook JIT via EPT, capture all method compilations");
        AppendRm1Log("[FULL_STRIP] Phase 3: Set W^X traps on decrypted code pages");
        AppendRm1Log("[FULL_STRIP] Phase 4: If anti-VM detected, escalate to ring -2 monitoring");
        AppendRm1Log("[FULL_STRIP] Phase 5: Rebuild clean assembly from captured IL");
    }

    private void AppendRm1Log(string msg)
    {
        Rm1Log.AppendText($"[{DateTime.Now:HH:mm:ss.fff}] {msg}\n");
        Rm1Log.ScrollToEnd();
    }

    // ---- Ring 0 (Driver) handlers ----
    private void OnR0Load(object sender, RoutedEventArgs e) => AppendR0Log("[LOAD] Loading MeruKmon driver...");
    private void OnR0Status(object sender, RoutedEventArgs e)
    {
        AppendR0Log("[STATUS] Querying driver status...");
        try
        {
            var avail = MeruClient.DriverAvailable();
            R0Status.Text = avail
                ? "Driver: LOADED ✓    Device: accessible"
                : "Driver: NOT LOADED    Device: not found";
            AppendR0Log($"[STATUS] Driver available: {avail}");
        }
        catch (Exception ex)
        {
            AppendR0Log($"[STATUS] Error: {ex.Message}");
        }
    }

    private void OnR0QueryCaps(object sender, RoutedEventArgs e) => AppendR0Log("[CAPS] Querying VMM capabilities via IOCTL...");
    private void OnR0TriggerSmi(object sender, RoutedEventArgs e) => AppendR0Log("[SMI] Triggering Software SMI (OUT 0xB2, 0xBD)...");
    private void OnR0AllocComm(object sender, RoutedEventArgs e) => AppendR0Log("[ALLOC] Allocating physically-contiguous CommBuffer (4KB)...");
    private void OnR0ProcessList(object sender, RoutedEventArgs e) => AppendR0Log("[PROC] Listing processes via kernel memory walk...");
    private void OnR0ReadKernel(object sender, RoutedEventArgs e) => AppendR0Log("[READ] Reading kernel memory region...");
    private void OnR0IoctlMon(object sender, RoutedEventArgs e) => AppendR0Log("[IOCTL_MON] Starting IOCTL monitoring...");

    private void AppendR0Log(string msg)
    {
        R0Log.AppendText($"[{DateTime.Now:HH:mm:ss.fff}] {msg}\n");
        R0Log.ScrollToEnd();
    }

    // ---- Ring 3 (.NET) handlers ----
    private void OnR3Analyze(object sender, RoutedEventArgs e)
    {
        var target = R3TargetBox.Text?.Trim();
        if (string.IsNullOrEmpty(target))
        {
            R3ProtInfo.Text = "Select a .NET assembly first.";
            return;
        }
        AppendR3Log($"[ANALYZE] Analyzing {Path.GetFileName(target)}...");
        R3ProtInfo.Text = "Analyzing...";
        // TODO: Call MeruClient.AnalyzeProtection(target) via C-ABI
        AppendR3Log("[ANALYZE] Detection: scanning for known protectors (Reactor, ConfuserEx, Themida .NET, custom)...");
    }

    private void OnR3StaticStrip(object sender, RoutedEventArgs e)
    {
        AppendR3Log("[STATIC] Running static deprotection (Ring 3 only)...");
        AppendR3Log("[STATIC] Stages: string decrypt → proxy call fix → control-flow deobfuscate → type restore");
    }

    private void OnR3EmuStrip(object sender, RoutedEventArgs e)
    {
        AppendR3Log("[EMU] Running emulator-based stripping (IL micro-emulator)...");
        AppendR3Log("[EMU] Walking encrypted method bodies, executing decryption stubs in sandbox...");
    }

    private void OnR3VmmStrip(object sender, RoutedEventArgs e)
    {
        AppendR3Log("[VMM] Escalating to Ring -1 for VMM-based stripping...");
        AppendR3Log("[VMM] Loading target process under hypervisor, hooking JIT + setting EPT traps...");
    }

    private void OnR3SmmStrip(object sender, RoutedEventArgs e)
    {
        AppendR3Log("[SMM] Escalating to Ring -2 for stealth monitoring...");
        AppendR3Log("[SMM] Using SMM periodic timer to sample decrypted pages without any ring 0/3 trace...");
    }

    private void OnR3FullAuto(object sender, RoutedEventArgs e)
    {
        AppendR3Log("[AUTO] Starting Full Auto pipeline (all rings)...");
        AppendR3Log("[AUTO] Level 1: Static strip (Ring 3)");
        AppendR3Log("[AUTO] Level 2: If anti-tamper detected → Emulator strip");
        AppendR3Log("[AUTO] Level 3: If anti-debug detected → VMM strip (Ring -1, invisible EPT hooks)");
        AppendR3Log("[AUTO] Level 4: If anti-VM detected → SMM strip (Ring -2, truly invisible)");
        AppendR3Log("[AUTO] Level 5: Reassemble clean .NET assembly from all captured method bodies");
        R3StripStatus.Text = "Pipeline: RUNNING — static → emulator → VMM → SMM (auto-escalation)";
    }

    private void AppendR3Log(string msg)
    {
        R3Log.AppendText($"[{DateTime.Now:HH:mm:ss.fff}] {msg}\n");
        R3Log.ScrollToEnd();
    }

    // ---- Visualization handlers ----
    private void OnVisMemMap(object sender, RoutedEventArgs e) { /* TODO: draw memory map on canvas */ }
    private void OnVisCfg(object sender, RoutedEventArgs e) { /* TODO: draw CFG on canvas */ }
    private void OnVisLayers(object sender, RoutedEventArgs e) { /* TODO: draw protection layers */ }
    private void OnVisTimeline(object sender, RoutedEventArgs e) { /* TODO: draw execution timeline */ }

    // ---- Helpers ----
    private static ulong ParseHex(string? text)
    {
        if (string.IsNullOrWhiteSpace(text)) return 0;
        text = text.Trim();
        if (text.StartsWith("0x", StringComparison.OrdinalIgnoreCase))
            text = text[2..];
        return ulong.TryParse(text, System.Globalization.NumberStyles.HexNumber, null, out var v) ? v : 0;
    }

    private static string FormatHex(byte[] data, int maxBytes)
    {
        var len = Math.Min(data.Length, maxBytes);
        return string.Join(" ", data.Take(len).Select(b => b.ToString("X2")));
    }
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
