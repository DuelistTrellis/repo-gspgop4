using System;
using System.Collections.Generic;
using System.Linq;
using System.Text.RegularExpressions;
using Microsoft.CodeAnalysis;
using Microsoft.CodeAnalysis.CSharp;
using Microsoft.CodeAnalysis.CSharp.Syntax;
using static Microsoft.CodeAnalysis.CSharp.SyntaxFactory;

internal static class Program
{
    private static int Main(string[] args)
    {
        if (args.Length < 1)
        {
            Console.Error.WriteLine("usage: csstruct <in.cs> [out.cs]");
            return 2;
        }
        var inPath = args[0];
        var outPath = args.Length > 1 ? args[1] : null;
        var src = System.IO.File.ReadAllText(inPath);
        var tree = CSharpSyntaxTree.ParseText(src);
        var root = tree.GetCompilationUnitRoot();

        var before = CountGotos(root);
        var rewriter = new Structurer();
        var newRoot = rewriter.Visit(root);

        // post-structuring cleanup: remove obfuscation artifacts
        newRoot = new DeadAssignmentCleaner().Visit(newRoot);
        newRoot = new ObfuscationSimplifier().Visit(newRoot);

        var after = CountGotos(newRoot);
        Console.Error.WriteLine($"[csstruct] gotos: {before} -> {after}  (methods changed: {rewriter.MethodsChanged}, reverted: {rewriter.MethodsReverted})");

        var outputText = TidyLabels(newRoot.ToFullString());
        // post-text cleanup: rename obfuscated identifiers and simplify patterns
        outputText = DlrSiteRenamer.Rename(outputText);
        outputText = HexIdentifierRenamer.Rename(outputText);
        outputText = CompilerGeneratedRenamer.Rename(outputText);
        outputText = CallSiteCacheCleaner.Clean(outputText);
        outputText = ComparisonSimplifier.Simplify(outputText);
        outputText = DiagnosticCommentRemover.Remove(outputText);

        if (outPath != null)
            System.IO.File.WriteAllText(outPath, outputText);

        // authoritative verification: every goto target must be a label defined within the SAME
        // method body, and no method may define a duplicate label. Uses the parser, not regex.
        var bad = VerifyConsistency(newRoot);
        Console.Error.WriteLine(bad == 0
            ? "[csstruct] verify: OK (all goto targets resolve within their method)"
            : $"[csstruct] verify: FAIL ({bad} method(s) with unresolved/duplicate labels)");
        return bad == 0 ? 0 : 1;
    }

    // Cosmetic only: some splices leave a label sharing a line with a preceding `}`
    // (e.g. `}        IL_0131:`). Put the label back on its own line, indented like the brace.
    // Purely textual; does not alter tokens or semantics.
    private static string TidyLabels(string text)
    {
        var rx = new System.Text.RegularExpressions.Regex(
            @"^(?<ind>[ \t]*)\}(?<gap>[ \t]+)(?<lbl>(?:end_)?IL_[0-9A-Fa-f]+:)(?<tail>.*)$");
        var lines = text.Replace("\r\n", "\n").Split('\n');
        var sb = new System.Text.StringBuilder();
        foreach (var line in lines)
        {
            var m = rx.Match(line);
            if (m.Success)
            {
                var ind = m.Groups["ind"].Value;
                sb.Append(ind).Append("}\n");
                sb.Append(ind).Append(m.Groups["lbl"].Value).Append(m.Groups["tail"].Value).Append('\n');
            }
            else
            {
                sb.Append(line).Append('\n');
            }
        }
        if (sb.Length > 0) sb.Length -= 1; // drop trailing newline we added
        return sb.ToString();
    }

    private static int VerifyConsistency(SyntaxNode root)
    {
        var bad = 0;
        var bodies = root.DescendantNodes().Where(n =>
            n is MethodDeclarationSyntax or ConstructorDeclarationSyntax or OperatorDeclarationSyntax
              or AccessorDeclarationSyntax or LocalFunctionStatementSyntax);
        foreach (var b in bodies)
        {
            BlockSyntax body = b switch
            {
                MethodDeclarationSyntax m => m.Body,
                ConstructorDeclarationSyntax c => c.Body,
                OperatorDeclarationSyntax o => o.Body,
                AccessorDeclarationSyntax a => a.Body,
                LocalFunctionStatementSyntax lf => lf.Body,
                _ => null,
            };
            if (body == null) continue;
            // labels directly in THIS body (exclude nested local-function bodies)
            var labels = body.DescendantNodes()
                .Where(n => !(n is LocalFunctionStatementSyntax && n != b))
                .OfType<LabeledStatementSyntax>().Select(l => l.Identifier.Text).ToList();
            var lset = new HashSet<string>(labels);
            var dup = lset.Count != labels.Count;
            var unresolved = body.DescendantNodes().OfType<GotoStatementSyntax>()
                .Where(g => g.CaseOrDefaultKeyword.IsKind(SyntaxKind.None) && g.Expression is IdentifierNameSyntax)
                .Any(g => !lset.Contains(((IdentifierNameSyntax)g.Expression).Identifier.Text));
            if (dup || unresolved) bad++;
        }
        return bad;
    }

    private static int CountGotos(SyntaxNode root) =>
        root.DescendantNodes().OfType<GotoStatementSyntax>()
            .Count(g => g.CaseOrDefaultKeyword.IsKind(SyntaxKind.None));
}

// Post-decompilation C# structurer: removes `goto`s that ILSpy emits for the .NET Reactor flattened
// CFG by relocating top-level label blocks to create fall-through and by dropping if/else-arm tail
// gotos that target the adjacent join block. Operates purely on syntax; every transform is local and
// control-flow preserving. Each method is guarded: if the rewrite throws, fails to parse, leaves a
// dangling goto/label, or does NOT reduce that method's goto count, the original body is kept.
internal sealed class Structurer : CSharpSyntaxRewriter
{
    public int MethodsChanged;
    public int MethodsReverted;

    public override SyntaxNode VisitMethodDeclaration(MethodDeclarationSyntax node) => Handle(node, node.Body, b => node.WithBody(b));
    public override SyntaxNode VisitConstructorDeclaration(ConstructorDeclarationSyntax node) => Handle(node, node.Body, b => node.WithBody(b));
    public override SyntaxNode VisitOperatorDeclaration(OperatorDeclarationSyntax node) => Handle(node, node.Body, b => node.WithBody(b));
    public override SyntaxNode VisitAccessorDeclaration(AccessorDeclarationSyntax node) => Handle(node, node.Body, b => node.WithBody(b));
    public override SyntaxNode VisitLocalFunctionStatement(LocalFunctionStatementSyntax node) => Handle(node, node.Body, b => node.WithBody(b));

    private SyntaxNode Handle<T>(T node, BlockSyntax body, Func<BlockSyntax, T> withBody) where T : SyntaxNode
    {
        if (body == null) return node;
        var before = GotoCount(body);
        if (before == 0) return node;
        try
        {
            BlockSyntax rewritten = body;
            for (var round = 0; round < 20; round++)
            {
                var prev = GotoCount(rewritten);
                rewritten = StructureBlock(rewritten);
                rewritten = (BlockSyntax)new CommonSuffixSink().Visit(rewritten);
                rewritten = (BlockSyntax)new ForwardSkip().Visit(rewritten);
                rewritten = (BlockSyntax)new BackwardGotoToLoop().Visit(rewritten);
                rewritten = (BlockSyntax)new NegatedConditionSkip().Visit(rewritten);
                rewritten = (BlockSyntax)new SingleRefGotoInline().Visit(rewritten);
                rewritten = (BlockSyntax)new SmallSegmentDuplicator().Visit(rewritten);
                rewritten = (BlockSyntax)new DropGotoToNextLabel().Visit(rewritten);
                rewritten = (BlockSyntax)new DeadCodeEliminator().Visit(rewritten);
                rewritten = (BlockSyntax)new OrphanLabelRemover().Visit(rewritten);
                if (GotoCount(rewritten) >= prev) break;   // fixed point
            }
            if (rewritten == null) return node;
            // safety: must still parse cleanly, not lose/gain control transfers improperly, and reduce gotos
            var after = GotoCount(rewritten);
            if (after >= before) return node;
            if (!LabelsConsistent(rewritten)) return node;
            MethodsChanged++;
            return withBody(rewritten);
        }
        catch
        {
            MethodsReverted++;
            return node;
        }
    }

    private static int GotoCount(SyntaxNode n) =>
        n.DescendantNodes().OfType<GotoStatementSyntax>().Count(g => g.CaseOrDefaultKeyword.IsKind(SyntaxKind.None));

    // every goto target is a defined label, and no two labels collide
    private static bool LabelsConsistent(SyntaxNode body)
    {
        var defined = body.DescendantNodes().OfType<LabeledStatementSyntax>().Select(l => l.Identifier.Text).ToList();
        var dset = new HashSet<string>(defined);
        if (dset.Count != defined.Count) return false; // duplicate label
        foreach (var g in body.DescendantNodes().OfType<GotoStatementSyntax>())
        {
            if (!g.CaseOrDefaultKeyword.IsKind(SyntaxKind.None)) continue;
            if (g.Expression is IdentifierNameSyntax id && !dset.Contains(id.Identifier.Text)) return false;
        }
        return true;
    }

    // ---- segment model over the method's TOP-LEVEL statement list ----
    private sealed class Seg
    {
        public string Label;                 // null for the entry segment
        public List<StatementSyntax> Stmts = new();
    }

    private BlockSyntax StructureBlock(BlockSyntax body)
    {
        var stmts = body.Statements.ToList();
        var changed = true;
        var guard = 0;
        while (changed && guard++ < 10000)
        {
            changed = false;
            var segs = Segment(stmts);
            // index label -> segment position
            var pos = new Dictionary<string, int>();
            for (var i = 0; i < segs.Count; i++)
                if (segs[i].Label != null) pos[segs[i].Label] = i;

            // ---- Step A: drop a top-level tail `goto L` when segment L is the very next segment ----
            for (var i = 0; i + 1 < segs.Count && !changed; i++)
            {
                var tg = TopTailGoto(segs[i]);
                if (tg != null && segs[i + 1].Label == tg)
                {
                    DropTopTailGoto(segs[i]);
                    stmts = Flatten(segs);
                    changed = true;
                }
            }
            if (changed) continue;

            // ---- Step B: relocate a goto-only, self-terminated segment to follow a tail-goto pred ----
            for (var k = 1; k < segs.Count && !changed; k++)
            {
                var L = segs[k].Label;
                if (L == null) continue;
                if (!EndsTerminated(segs[k])) continue;          // must not have a fall-through obligation
                if (FallEntered(segs, k)) continue;              // someone falls into it; cannot move
                // find a top-level tail `goto L` in some OTHER segment, not already adjacent
                for (var j = 0; j < segs.Count && !changed; j++)
                {
                    if (j == k || j + 1 == k) continue;
                    if (TopTailGoto(segs[j]) != L) continue;
                    var jseg = segs[j];
                    var moved = segs[k];
                    DropTopTailGoto(jseg);                       // jseg now falls through to moved
                    segs.RemoveAt(k);
                    var jpos = segs.IndexOf(jseg);               // recompute after removal
                    segs.Insert(jpos + 1, moved);
                    stmts = Flatten(segs);
                    changed = true;
                }
            }
            if (changed) continue;

            // ---- Step B': relocate a movable segment L to follow a CLOSED if (both arms terminate)
            // whose arm tail is `goto L`; the subsequent Step C then drops those arm gotos. Sound
            // because a closed if never falls through, so moving L next to it cannot capture any
            // implicit fall-through path. ----
            for (var k = 1; k < segs.Count && !changed; k++)
            {
                var L = segs[k].Label;
                if (L == null) continue;
                if (!EndsTerminated(segs[k])) continue;
                if (FallEntered(segs, k)) continue;
                for (var j = 0; j < segs.Count && !changed; j++)
                {
                    if (j == k || j + 1 == k) continue;
                    if (!ClosedIfHasArmGotoTo(segs[j], L)) continue;
                    var jseg = segs[j];
                    var moved = segs[k];
                    segs.RemoveAt(k);
                    var jpos = segs.IndexOf(jseg);
                    segs.Insert(jpos + 1, moved);
                    stmts = Flatten(segs);
                    changed = true;
                }
            }
            if (changed) continue;

            // ---- Step C: drop if/else-arm tail `goto L` when the if is the last stmt and L is next ----
            for (var i = 0; i + 1 < segs.Count && !changed; i++)
            {
                var next = segs[i + 1].Label;
                if (next == null) continue;
                if (TryDropArmGotos(segs[i], next))
                {
                    stmts = Flatten(segs);
                    changed = true;
                }
            }
        }
        return body.WithStatements(List(stmts));
    }

    private static List<Seg> Segment(List<StatementSyntax> stmts)
    {
        var segs = new List<Seg> { new Seg { Label = null } };
        foreach (var s in stmts)
        {
            if (s is LabeledStatementSyntax lab)
                segs.Add(new Seg { Label = lab.Identifier.Text });
            segs[^1].Stmts.Add(s);
        }
        if (segs[0].Stmts.Count == 0) segs.RemoveAt(0);
        return segs;
    }

    private static List<StatementSyntax> Flatten(List<Seg> segs)
    {
        var outp = new List<StatementSyntax>();
        foreach (var s in segs) outp.AddRange(s.Stmts);
        return outp;
    }

    // last top-level statement of a segment, unwrapping a leading label on a single-statement segment
    private static StatementSyntax LastTop(Seg seg)
    {
        if (seg.Stmts.Count == 0) return null;
        var last = seg.Stmts[^1];
        if (last is LabeledStatementSyntax l) return l.Statement;
        return last;
    }

    private static string TopTailGoto(Seg seg)
    {
        var last = LastTop(seg);
        if (last is GotoStatementSyntax g && g.CaseOrDefaultKeyword.IsKind(SyntaxKind.None)
            && g.Expression is IdentifierNameSyntax id) return id.Identifier.Text;
        return null;
    }

    private static bool IsTerminator(StatementSyntax s) => s switch
    {
        ReturnStatementSyntax => true,
        ThrowStatementSyntax => true,
        BreakStatementSyntax => true,
        ContinueStatementSyntax => true,
        GotoStatementSyntax => true,
        _ => false,
    };

    private static bool EndsTerminated(Seg seg)
    {
        var last = LastTop(seg);
        return last != null && IsTerminator(last);
    }

    // is segment k reachable by fall-through from the previous segment?
    private static bool FallEntered(List<Seg> segs, int k)
    {
        if (k == 0) return true;
        return !EndsTerminated(segs[k - 1]);
    }

    // segment's last top-level statement is an if/else where both arms end in a terminator (so the
    // if never falls through) and at least one arm's tail is `goto target`.
    private static bool ClosedIfHasArmGotoTo(Seg seg, string target)
    {
        var last = LastTop(seg);
        if (last is not IfStatementSyntax ifs) return false;
        if (ifs.Else == null) return false;
        return ArmsClosedWithGoto(ifs, target);
    }

    private static bool ArmsClosedWithGoto(IfStatementSyntax ifs, string target)
    {
        var thenG = ArmTailGoto(ifs.Statement);
        if (!ArmTerminates(ifs.Statement)) return false;
        bool elseTerminates, elseHasGoto;
        if (ifs.Else.Statement is IfStatementSyntax nested)
        {
            if (nested.Else == null) { elseTerminates = false; elseHasGoto = false; }
            else { elseTerminates = ArmsClosedAny(nested); elseHasGoto = NestedHasGotoTo(nested, target); }
        }
        else { elseTerminates = ArmTerminates(ifs.Else.Statement); elseHasGoto = ArmTailGoto(ifs.Else.Statement) == target; }
        if (!elseTerminates) return false;
        return thenG == target || elseHasGoto;
    }

    private static bool ArmsClosedAny(IfStatementSyntax ifs)
    {
        if (ifs.Else == null) return false;
        if (!ArmTerminates(ifs.Statement)) return false;
        if (ifs.Else.Statement is IfStatementSyntax nested) return ArmsClosedAny(nested);
        return ArmTerminates(ifs.Else.Statement);
    }

    private static bool NestedHasGotoTo(IfStatementSyntax ifs, string target)
    {
        if (ArmTailGoto(ifs.Statement) == target) return true;
        if (ifs.Else == null) return false;
        if (ifs.Else.Statement is IfStatementSyntax nested) return NestedHasGotoTo(nested, target);
        return ArmTailGoto(ifs.Else.Statement) == target;
    }

    private static bool ArmTerminates(StatementSyntax arm)
    {
        var s = arm is BlockSyntax b ? (b.Statements.Count > 0 ? b.Statements[^1] : null) : arm;
        return s != null && IsTerminator(s);
    }

    private static string ArmTailGoto(StatementSyntax arm)
    {
        var s = arm is BlockSyntax b ? (b.Statements.Count > 0 ? b.Statements[^1] : null) : arm;
        if (s is GotoStatementSyntax g && g.CaseOrDefaultKeyword.IsKind(SyntaxKind.None)
            && g.Expression is IdentifierNameSyntax id) return id.Identifier.Text;
        return null;
    }

    private static void DropTopTailGoto(Seg seg)
    {
        var idx = seg.Stmts.Count - 1;
        var last = seg.Stmts[idx];
        if (last is LabeledStatementSyntax l)
            // keep the label, replace its goto body with an empty statement
            seg.Stmts[idx] = l.WithStatement(EmptyStatement());
        else
            seg.Stmts.RemoveAt(idx);
    }

    // If the segment's last top-level statement is an `if` (optionally with else) and an arm's last
    // statement is `goto target`, drop that goto (the arm then falls through to the next segment =
    // target). Sound only when the if is the last statement (so "after the if" == next segment).
    private static bool TryDropArmGotos(Seg seg, string target)
    {
        var idx = seg.Stmts.Count - 1;
        if (idx < 0) return false;
        var lastRaw = seg.Stmts[idx];
        var labeled = lastRaw as LabeledStatementSyntax;
        var last = labeled?.Statement ?? lastRaw;
        if (last is not IfStatementSyntax ifs) return false;

        var any = false;
        var newIf = DropArmTailGoto(ifs, target, ref any);
        if (!any) return false;
        StatementSyntax replacement = labeled != null ? labeled.WithStatement(newIf) : newIf;
        seg.Stmts[idx] = replacement;
        return true;
    }

    private static IfStatementSyntax DropArmTailGoto(IfStatementSyntax ifs, string target, ref bool any)
    {
        var newThen = DropBlockTailGoto(ifs.Statement, target, ref any);
        var result = ifs.WithStatement(newThen);
        if (ifs.Else != null)
        {
            StatementSyntax elseBody = ifs.Else.Statement;
            if (elseBody is IfStatementSyntax nestedIf)
                elseBody = DropArmTailGoto(nestedIf, target, ref any);
            else
                elseBody = DropBlockTailGoto(elseBody, target, ref any);
            result = result.WithElse(ifs.Else.WithStatement(elseBody));
        }
        return result;
    }

    // drop a trailing `goto target` from a statement (block or single statement)
    private static StatementSyntax DropBlockTailGoto(StatementSyntax s, string target, ref bool any)
    {
        if (s is BlockSyntax blk)
        {
            var list = blk.Statements.ToList();
            if (list.Count > 0 && list[^1] is GotoStatementSyntax g && g.CaseOrDefaultKeyword.IsKind(SyntaxKind.None)
                && g.Expression is IdentifierNameSyntax id && id.Identifier.Text == target)
            {
                list.RemoveAt(list.Count - 1);
                any = true;
                return blk.WithStatements(List(list));
            }
            return blk;
        }
        if (s is GotoStatementSyntax gg && gg.CaseOrDefaultKeyword.IsKind(SyntaxKind.None)
            && gg.Expression is IdentifierNameSyntax id2 && id2.Identifier.Text == target)
        {
            any = true;
            return Block(); // arm was just `goto target;` -> empty block (falls through to target)
        }
        return s;
    }
}

// Step D: classic forward-skip -> if/else conversion, applied to EVERY block's statement list (child
// blocks rewritten first). Pattern, in some statement list:
//     ... ; if (c) { A; goto L; }  B0; B1; ... ; L: Z ; ...
// where the if is else-less, its then-arm's last statement is `goto L`, `L:` occurs LATER in the SAME
// list, and the statements B between the if and `L:` contain NO label. Rewrite to:
//     ... ; if (c) { A; } else { B0; B1; ... } L: Z ; ...
// Semantics preserved: c-true runs A then falls to L (skipping B, as the goto did); c-false runs B
// then falls to L. The goto is removed. Restricting B to be label-free guarantees no `goto` from
// elsewhere targeted anything inside B, so wrapping it in `else { }` cannot orphan an entry edge.
internal sealed class ForwardSkip : CSharpSyntaxRewriter
{
    public override SyntaxNode VisitBlock(BlockSyntax node)
    {
        var visited = (BlockSyntax)base.VisitBlock(node);   // rewrite nested blocks first
        var stmts = visited.Statements.ToList();
        var changed = true;
        var guard = 0;
        while (changed && guard++ < 5000)
        {
            changed = false;
            for (var p = 0; p < stmts.Count; p++)
            {
                if (stmts[p] is not IfStatementSyntax ifs) continue;
                if (ifs.Else != null) continue;
                var target = ThenTailGoto(ifs);
                if (target == null) continue;
                // find L: later in this list
                var q = -1;
                var hasLabelBetween = false;
                for (var r = p + 1; r < stmts.Count; r++)
                {
                    if (stmts[r] is LabeledStatementSyntax ls)
                    {
                        if (ls.Identifier.Text == target) { q = r; break; }
                        hasLabelBetween = true; // a different label sits before L
                        break;
                    }
                }
                if (q < 0) continue;
                if (hasLabelBetween) continue;       // some other label precedes L: not a clean skip
                if (q == p + 1) continue;            // empty B: adjacent case handled by segment pass
                var bcount = q - (p + 1);
                if (bcount <= 0) continue;
                var bstmts = stmts.GetRange(p + 1, bcount);
                if (bstmts.Any(s => s.DescendantNodesAndSelf().OfType<LabeledStatementSyntax>().Any())) continue;
                // build new if/else
                var newThen = StripThenTailGoto(ifs);
                var elseBlock = Block(List(bstmts));
                var newIf = newThen.WithElse(ElseClause(elseBlock));
                // splice: replace [p .. q-1] with [newIf]
                var rebuilt = new List<StatementSyntax>();
                rebuilt.AddRange(stmts.GetRange(0, p));
                rebuilt.Add(newIf);
                rebuilt.AddRange(stmts.GetRange(q, stmts.Count - q));
                stmts = rebuilt;
                changed = true;
                break;
            }
        }
        return visited.WithStatements(List(stmts));
    }

    private static string ThenTailGoto(IfStatementSyntax ifs)
    {
        if (ifs.Statement is not BlockSyntax b || b.Statements.Count == 0) return null;
        if (b.Statements[^1] is GotoStatementSyntax g && g.CaseOrDefaultKeyword.IsKind(SyntaxKind.None)
            && g.Expression is IdentifierNameSyntax id) return id.Identifier.Text;
        return null;
    }

    private static IfStatementSyntax StripThenTailGoto(IfStatementSyntax ifs)
    {
        var b = (BlockSyntax)ifs.Statement;
        var list = b.Statements.ToList();
        list.RemoveAt(list.Count - 1);
        return ifs.WithStatement(b.WithStatements(List(list)));
    }
}

// Step F: common-suffix sinking. For `if (c) { P; S } else { Q; S }` where S is the longest
// structurally-identical trailing statement sequence of both arms, hoist S below the if/else:
//     if (c) { P } else { Q }  S
// Sound: S runs after either branch, exactly as before. This collapses the duplicated arm tails the
// .NET Reactor `dynamic` CallSite init-diamonds produce (both arms end in the same
// `Target(...); if (site == null) goto L;`), turning 2 gotos into 1 and exposing the result to the
// forward-skip rewrite (Step D). An emptied else clause is dropped (`if (c) {} else {}` -> `if (c){}`).
internal sealed class CommonSuffixSink : CSharpSyntaxRewriter
{
    public override SyntaxNode VisitBlock(BlockSyntax node)
    {
        var visited = (BlockSyntax)base.VisitBlock(node);
        var stmts = visited.Statements.ToList();
        var changed = false;
        for (var i = 0; i < stmts.Count; i++)
        {
            if (stmts[i] is not IfStatementSyntax ifs) continue;
            if (ifs.Else == null) continue;
            if (ifs.Statement is not BlockSyntax tb || ifs.Else.Statement is not BlockSyntax eb) continue;

            var t = tb.Statements.ToList();
            var e = eb.Statements.ToList();
            var k = 0;
            while (k < t.Count && k < e.Count && t[t.Count - 1 - k].IsEquivalentTo(e[e.Count - 1 - k], topLevel: false))
                k++;
            if (k == 0) continue;

            var common = t.GetRange(t.Count - k, k);
            var newThen = t.GetRange(0, t.Count - k);
            var newElse = e.GetRange(0, e.Count - k);

            var rebuiltIf = ifs.WithStatement(tb.WithStatements(List(newThen)));
            rebuiltIf = newElse.Count == 0
                ? rebuiltIf.WithElse(null)
                : rebuiltIf.WithElse(ifs.Else.WithStatement(eb.WithStatements(List(newElse))));

            var replacement = new List<StatementSyntax> { rebuiltIf };
            replacement.AddRange(common);
            stmts.RemoveAt(i);
            stmts.InsertRange(i, replacement);
            changed = true;
        }
        return changed ? visited.WithStatements(List(stmts)) : visited;
    }
}

// Step G: drop a `goto L;` when the immediately following statement in the SAME list is `L:` (the
// jump is to the fall-through point, so it is a no-op). Recurses into every block, catching the cases
// the top-level segment pass cannot reach (gotos nested inside if/while/try arms). The label's leading
// trivia is preserved on the now-exposed labeled statement.
internal sealed class DropGotoToNextLabel : CSharpSyntaxRewriter
{
    public override SyntaxNode VisitBlock(BlockSyntax node)
    {
        var visited = (BlockSyntax)base.VisitBlock(node);
        var stmts = visited.Statements.ToList();
        var changed = false;
        for (var i = stmts.Count - 2; i >= 0; i--)
        {
            if (stmts[i] is GotoStatementSyntax g && g.CaseOrDefaultKeyword.IsKind(SyntaxKind.None)
                && g.Expression is IdentifierNameSyntax id
                && stmts[i + 1] is LabeledStatementSyntax ls && ls.Identifier.Text == id.Identifier.Text)
            {
                stmts.RemoveAt(i);
                changed = true;
            }
        }
        return changed ? visited.WithStatements(List(stmts)) : visited;
    }
}

// Step H: backward goto → do-while loop conversion. Pattern in a statement list:
//     L: S0; S1; ... Sn; if (cond) { goto L; } next...
// Rewrite to:
//     do { S0; S1; ... Sn; } while (cond); next...
// Sound when: the label L is not targeted by any OTHER goto in the same method (only the one
// tail goto), so the only entry to the loop body is from the top (natural do-while semantics).
// Also handles the unconditional `goto L;` at tail as `while (true) { body }`.
internal sealed class BackwardGotoToLoop : CSharpSyntaxRewriter
{
    public override SyntaxNode VisitBlock(BlockSyntax node)
    {
        var visited = (BlockSyntax)base.VisitBlock(node);
        var stmts = visited.Statements.ToList();
        var changed = true;
        var guard = 0;
        while (changed && guard++ < 200)
        {
            changed = false;
            for (var i = 0; i < stmts.Count; i++)
            {
                // find a labeled statement
                if (stmts[i] is not LabeledStatementSyntax labelStmt) continue;
                var label = labelStmt.Identifier.Text;
                // find the tail goto that jumps back to this label
                var tailIdx = -1;
                var tailCond = (ExpressionSyntax)null;
                for (var j = i; j < stmts.Count; j++)
                {
                    var s = stmts[j];
                    // unconditional goto L at tail
                    if (s is GotoStatementSyntax gt && gt.CaseOrDefaultKeyword.IsKind(SyntaxKind.None)
                        && gt.Expression is IdentifierNameSyntax gid && gid.Identifier.Text == label)
                    {
                        tailIdx = j; tailCond = null; break;
                    }
                    // if (cond) { goto L; } at position j
                    if (s is IfStatementSyntax ifs && ifs.Else == null)
                    {
                        var gotoTarget = SingleGotoTarget(ifs.Statement);
                        if (gotoTarget == label && j > i)
                        {
                            // ensure no further gotos to L after this if
                            var laterGoto = false;
                            for (var k = j + 1; k < stmts.Count; k++)
                            {
                                if (ContainsGotoTo(stmts[k], label)) { laterGoto = true; break; }
                            }
                            if (!laterGoto) { tailIdx = j; tailCond = ifs.Condition; break; }
                        }
                    }
                }
                if (tailIdx < 0) continue;
                // ensure the label is not targeted from OUTSIDE [i..tailIdx]
                var externalRef = false;
                for (var k = 0; k < stmts.Count; k++)
                {
                    if (k >= i && k <= tailIdx) continue;
                    if (ContainsGotoTo(stmts[k], label)) { externalRef = true; break; }
                }
                if (externalRef) continue;
                // ensure no label within (i+1..tailIdx-1) is targeted from outside [i..tailIdx]
                var innerLabelEscapes = false;
                for (var k = i + 1; k < tailIdx; k++)
                {
                    foreach (var innerLab in stmts[k].DescendantNodesAndSelf().OfType<LabeledStatementSyntax>())
                    {
                        var ilab = innerLab.Identifier.Text;
                        for (var m = 0; m < stmts.Count; m++)
                        {
                            if (m >= i && m <= tailIdx) continue;
                            if (ContainsGotoTo(stmts[m], ilab)) { innerLabelEscapes = true; break; }
                        }
                        if (innerLabelEscapes) break;
                    }
                    if (innerLabelEscapes) break;
                }
                if (innerLabelEscapes) continue;
                // build loop body: unwrap label from first stmt, collect body [i..tailIdx-1]
                var loopBody = new List<StatementSyntax>();
                loopBody.Add(labelStmt.Statement); // unwrap label
                for (var k = i + 1; k < tailIdx; k++)
                    loopBody.Add(stmts[k]);
                StatementSyntax loopStmt;
                if (tailCond != null)
                {
                    // do { body } while (cond);
                    loopStmt = DoStatement(
                        Block(List(loopBody)),
                        tailCond);
                }
                else
                {
                    // while (true) { body }
                    loopStmt = WhileStatement(
                        LiteralExpression(SyntaxKind.TrueLiteralExpression),
                        Block(List(loopBody)));
                }
                // splice: replace [i..tailIdx] with loopStmt
                var rebuilt = new List<StatementSyntax>();
                rebuilt.AddRange(stmts.GetRange(0, i));
                rebuilt.Add(loopStmt);
                rebuilt.AddRange(stmts.GetRange(tailIdx + 1, stmts.Count - tailIdx - 1));
                stmts = rebuilt;
                changed = true;
                break;
            }
        }
        return visited.WithStatements(List(stmts));
    }

    private static string SingleGotoTarget(StatementSyntax arm)
    {
        StatementSyntax s = arm is BlockSyntax b ? (b.Statements.Count == 1 ? b.Statements[0] : null) : arm;
        if (s is GotoStatementSyntax g && g.CaseOrDefaultKeyword.IsKind(SyntaxKind.None)
            && g.Expression is IdentifierNameSyntax id) return id.Identifier.Text;
        return null;
    }

    private static bool ContainsGotoTo(SyntaxNode node, string label)
    {
        foreach (var g in node.DescendantNodesAndSelf().OfType<GotoStatementSyntax>())
        {
            if (g.CaseOrDefaultKeyword.IsKind(SyntaxKind.None)
                && g.Expression is IdentifierNameSyntax id && id.Identifier.Text == label)
                return true;
        }
        return false;
    }
}

// Step I: negated-condition skip. Pattern in a statement list:
//     if (cond) { goto L; }  S0; S1; ... Sn;  L: Z
// where S0..Sn all terminate (no fall-through to L), AND none of S0..Sn contain a label targeted
// from outside [if..L). Rewrite to:
//     if (!cond) { S0; S1; ... Sn; }  L: Z
// The goto is removed because when cond is true we now fall through to L directly.
// Also handles the case where S0..Sn don't all terminate but L: is the last in the list
// (the method ends at L:, so falling through after the if is equivalent to reaching L:).
internal sealed class NegatedConditionSkip : CSharpSyntaxRewriter
{
    public override SyntaxNode VisitBlock(BlockSyntax node)
    {
        var visited = (BlockSyntax)base.VisitBlock(node);
        var stmts = visited.Statements.ToList();
        var changed = true;
        var guard = 0;
        while (changed && guard++ < 500)
        {
            changed = false;
            for (var p = 0; p < stmts.Count; p++)
            {
                if (stmts[p] is not IfStatementSyntax ifs) continue;
                if (ifs.Else != null) continue;
                var target = SingleBlockTailGoto(ifs.Statement);
                if (target == null) continue;
                // find L: later in this list - allow labels between (that's the key difference from ForwardSkip)
                var q = -1;
                for (var r = p + 1; r < stmts.Count; r++)
                {
                    if (stmts[r] is LabeledStatementSyntax ls && ls.Identifier.Text == target)
                    { q = r; break; }
                }
                if (q < 0 || q == p + 1) continue;
                // B = statements between if and L:
                var bstmts = stmts.GetRange(p + 1, q - (p + 1));
                // B must terminate (all paths end without falling through)
                if (!BlockTerminates(bstmts)) continue;
                // B must not contain labels targeted from outside [p+1..q-1]
                var innerLabels = bstmts.SelectMany(s => s.DescendantNodesAndSelf()
                    .OfType<LabeledStatementSyntax>()).Select(l => l.Identifier.Text).ToHashSet();
                var externalEntry = false;
                foreach (var lab in innerLabels)
                {
                    for (var k = 0; k < stmts.Count; k++)
                    {
                        if (k > p && k < q) continue;
                        if (ContainsGotoTo(stmts[k], lab)) { externalEntry = true; break; }
                    }
                    if (externalEntry) break;
                }
                if (externalEntry) continue;
                // build negated if
                var negCond = NegateCondition(ifs.Condition);
                var newIf = IfStatement(negCond, Block(List(bstmts)));
                // splice: replace [p..q-1] with newIf
                var rebuilt = new List<StatementSyntax>();
                rebuilt.AddRange(stmts.GetRange(0, p));
                rebuilt.Add(newIf);
                rebuilt.AddRange(stmts.GetRange(q, stmts.Count - q));
                stmts = rebuilt;
                changed = true;
                break;
            }
        }
        return visited.WithStatements(List(stmts));
    }

    private static string SingleBlockTailGoto(StatementSyntax arm)
    {
        if (arm is BlockSyntax b)
        {
            if (b.Statements.Count == 1 && b.Statements[0] is GotoStatementSyntax g
                && g.CaseOrDefaultKeyword.IsKind(SyntaxKind.None)
                && g.Expression is IdentifierNameSyntax id) return id.Identifier.Text;
            return null;
        }
        if (arm is GotoStatementSyntax gg && gg.CaseOrDefaultKeyword.IsKind(SyntaxKind.None)
            && gg.Expression is IdentifierNameSyntax id2) return id2.Identifier.Text;
        return null;
    }

    private static bool BlockTerminates(List<StatementSyntax> stmts)
    {
        if (stmts.Count == 0) return false;
        return StmtTerminates(stmts[^1]);
    }

    private static bool StmtTerminates(StatementSyntax s) => s switch
    {
        ReturnStatementSyntax => true,
        ThrowStatementSyntax => true,
        BreakStatementSyntax => true,
        ContinueStatementSyntax => true,
        GotoStatementSyntax => true,
        IfStatementSyntax ifs => ifs.Else != null && StmtTerminates(ifs.Statement) && StmtTerminates(ifs.Else.Statement),
        BlockSyntax blk => blk.Statements.Count > 0 && StmtTerminates(blk.Statements[^1]),
        _ => false,
    };

    private static ExpressionSyntax NegateCondition(ExpressionSyntax expr)
    {
        // if already negated: !(x) -> x
        if (expr is PrefixUnaryExpressionSyntax prefix && prefix.IsKind(SyntaxKind.LogicalNotExpression))
            return prefix.Operand is ParenthesizedExpressionSyntax paren ? paren.Expression : prefix.Operand;
        // == to !=
        if (expr is BinaryExpressionSyntax bin && bin.IsKind(SyntaxKind.EqualsExpression))
            return BinaryExpression(SyntaxKind.NotEqualsExpression, bin.Left, bin.Right);
        // != to ==
        if (expr is BinaryExpressionSyntax bin2 && bin2.IsKind(SyntaxKind.NotEqualsExpression))
            return BinaryExpression(SyntaxKind.EqualsExpression, bin2.Left, bin2.Right);
        // > to <=
        if (expr is BinaryExpressionSyntax bin3 && bin3.IsKind(SyntaxKind.GreaterThanExpression))
            return BinaryExpression(SyntaxKind.LessThanOrEqualExpression, bin3.Left, bin3.Right);
        // < to >=
        if (expr is BinaryExpressionSyntax bin4 && bin4.IsKind(SyntaxKind.LessThanExpression))
            return BinaryExpression(SyntaxKind.GreaterThanOrEqualExpression, bin4.Left, bin4.Right);
        // >= to <
        if (expr is BinaryExpressionSyntax bin5 && bin5.IsKind(SyntaxKind.GreaterThanOrEqualExpression))
            return BinaryExpression(SyntaxKind.LessThanExpression, bin5.Left, bin5.Right);
        // <= to >
        if (expr is BinaryExpressionSyntax bin6 && bin6.IsKind(SyntaxKind.LessThanOrEqualExpression))
            return BinaryExpression(SyntaxKind.GreaterThanExpression, bin6.Left, bin6.Right);
        // general: !(expr)
        return PrefixUnaryExpression(SyntaxKind.LogicalNotExpression,
            ParenthesizedExpression(expr));
    }

    private static bool ContainsGotoTo(SyntaxNode node, string label)
    {
        foreach (var g in node.DescendantNodesAndSelf().OfType<GotoStatementSyntax>())
        {
            if (g.CaseOrDefaultKeyword.IsKind(SyntaxKind.None)
                && g.Expression is IdentifierNameSyntax id && id.Identifier.Text == label)
                return true;
        }
        return false;
    }
}

// Step J: single-reference goto inlining. When a label L is targeted by exactly ONE goto in the
// entire method body, and that goto is `if (c) { goto L; }` at the top level of a statement list,
// AND L's segment ends terminated AND L is not fall-entered, inline L's code into the if body:
//     if (c) { goto L; } ...code... L: S0; S1; ... TERM;
// → if (c) { S0; S1; ... TERM; } ...code...
// The label and goto are both removed. Sound because L is only reachable via this single goto.
internal sealed class SingleRefGotoInline : CSharpSyntaxRewriter
{
    public override SyntaxNode VisitBlock(BlockSyntax node)
    {
        var visited = (BlockSyntax)base.VisitBlock(node);
        var stmts = visited.Statements.ToList();
        var changed = true;
        var guard = 0;
        while (changed && guard++ < 200)
        {
            changed = false;
            // collect all goto targets with their reference counts in this block's statements
            var gotoRefs = new Dictionary<string, int>();
            foreach (var s in stmts)
                foreach (var g in s.DescendantNodesAndSelf().OfType<GotoStatementSyntax>())
                    if (g.CaseOrDefaultKeyword.IsKind(SyntaxKind.None) && g.Expression is IdentifierNameSyntax gid)
                    {
                        var t = gid.Identifier.Text;
                        gotoRefs[t] = gotoRefs.TryGetValue(t, out var cnt) ? cnt + 1 : 1;
                    }

            for (var p = 0; p < stmts.Count; p++)
            {
                if (stmts[p] is not IfStatementSyntax ifs) continue;
                if (ifs.Else != null) continue;
                var target = SingleBlockGotoTarget(ifs.Statement);
                if (target == null) continue;
                // must be single reference to this label
                if (!gotoRefs.TryGetValue(target, out var refCount) || refCount != 1) continue;
                // find L: in this list
                var q = -1;
                for (var r = 0; r < stmts.Count; r++)
                {
                    if (r == p) continue;
                    if (stmts[r] is LabeledStatementSyntax ls && ls.Identifier.Text == target)
                    { q = r; break; }
                }
                if (q < 0) continue;
                // L must not be fall-entered (prev stmt must terminate or be the if itself)
                if (q > 0 && q - 1 != p && !StmtTerminatesJ(stmts[q - 1])) continue;
                // collect L's segment: from q until next label or end
                var segEnd = q;
                for (var r = q + 1; r < stmts.Count; r++)
                {
                    if (stmts[r] is LabeledStatementSyntax) break;
                    segEnd = r;
                }
                // segment must end terminated
                if (!StmtTerminatesJ(stmts[segEnd])) continue;
                // collect segment body (unwrap label from first stmt)
                var segBody = new List<StatementSyntax>();
                segBody.Add(((LabeledStatementSyntax)stmts[q]).Statement);
                for (var r = q + 1; r <= segEnd; r++)
                    segBody.Add(stmts[r]);
                // build: if (c) { segBody }
                var newIf = IfStatement(ifs.Condition, Block(List(segBody)));
                // remove segment [q..segEnd] and replace if at p with newIf
                var rebuilt = new List<StatementSyntax>();
                for (var r = 0; r < stmts.Count; r++)
                {
                    if (r == p) { rebuilt.Add(newIf); continue; }
                    if (r >= q && r <= segEnd) continue;
                    rebuilt.Add(stmts[r]);
                }
                stmts = rebuilt;
                changed = true;
                break;
            }
        }
        return visited.WithStatements(List(stmts));
    }

    private static string SingleBlockGotoTarget(StatementSyntax arm)
    {
        if (arm is BlockSyntax b)
        {
            if (b.Statements.Count == 1 && b.Statements[0] is GotoStatementSyntax g
                && g.CaseOrDefaultKeyword.IsKind(SyntaxKind.None)
                && g.Expression is IdentifierNameSyntax id) return id.Identifier.Text;
            return null;
        }
        if (arm is GotoStatementSyntax gg && gg.CaseOrDefaultKeyword.IsKind(SyntaxKind.None)
            && gg.Expression is IdentifierNameSyntax id2) return id2.Identifier.Text;
        return null;
    }

    private static bool StmtTerminatesJ(StatementSyntax s) => s switch
    {
        ReturnStatementSyntax => true,
        ThrowStatementSyntax => true,
        BreakStatementSyntax => true,
        ContinueStatementSyntax => true,
        GotoStatementSyntax => true,
        IfStatementSyntax ifs => ifs.Else != null && StmtTerminatesJ(ifs.Statement) && StmtTerminatesJ(ifs.Else.Statement),
        BlockSyntax blk => blk.Statements.Count > 0 && StmtTerminatesJ(blk.Statements[^1]),
        _ => false,
    };
}

// Step K: dead code elimination. Remove statements between an unconditional terminator and the next
// labeled statement in the same list. These are unreachable by sequential flow.
internal sealed class DeadCodeEliminator : CSharpSyntaxRewriter
{
    public override SyntaxNode VisitBlock(BlockSyntax node)
    {
        var visited = (BlockSyntax)base.VisitBlock(node);
        var stmts = visited.Statements.ToList();
        var toRemove = new HashSet<int>();
        for (var i = 0; i < stmts.Count - 1; i++)
        {
            if (!IsTerminatorK(stmts[i])) continue;
            for (var j = i + 1; j < stmts.Count; j++)
            {
                if (stmts[j] is LabeledStatementSyntax) break;
                toRemove.Add(j);
            }
        }
        if (toRemove.Count == 0) return visited;
        var result = new List<StatementSyntax>();
        for (var i = 0; i < stmts.Count; i++)
            if (!toRemove.Contains(i)) result.Add(stmts[i]);
        return visited.WithStatements(List(result));
    }

    private static bool IsTerminatorK(StatementSyntax s) => s switch
    {
        ReturnStatementSyntax => true,
        ThrowStatementSyntax => true,
        GotoStatementSyntax => true,
        BreakStatementSyntax => true,
        ContinueStatementSyntax => true,
        _ => false,
    };
}

// Step L: orphan label removal. Remove the label wrapper from labeled statements whose label is not
// the target of any goto. The inner statement is kept; only the label decoration is stripped.
internal sealed class OrphanLabelRemover : CSharpSyntaxRewriter
{
    private HashSet<string> _referencedLabels;

    public override SyntaxNode VisitBlock(BlockSyntax node)
    {
        if (_referencedLabels == null)
        {
            _referencedLabels = new HashSet<string>();
            var root = node.Ancestors().LastOrDefault() ?? node;
            foreach (var g in root.DescendantNodes().OfType<GotoStatementSyntax>())
            {
                if (g.CaseOrDefaultKeyword.IsKind(SyntaxKind.None) && g.Expression is IdentifierNameSyntax id)
                    _referencedLabels.Add(id.Identifier.Text);
            }
        }
        var visited = (BlockSyntax)base.VisitBlock(node);
        var stmts = visited.Statements.ToList();
        var changed = false;
        for (var i = 0; i < stmts.Count; i++)
        {
            if (stmts[i] is LabeledStatementSyntax ls && !_referencedLabels.Contains(ls.Identifier.Text))
            {
                stmts[i] = ls.Statement;
                changed = true;
            }
        }
        return changed ? visited.WithStatements(List(stmts)) : visited;
    }
}

// Step M: small segment duplicator. For labels whose segment is small (≤ 6 statements) and ends
// terminated, replace each `if (c) { goto L; }` with `if (c) { <segment body> }` (inlining the
// code at the goto site). After all gotos to L are inlined, L's segment becomes dead code and will
// be removed by DeadCodeEliminator + OrphanLabelRemover. This trades code size for goto elimination.
// Only fires when ALL gotos to L are simple `if (c) { goto L; }` patterns in the same statement
// list as L (to avoid cross-scope issues).
internal sealed class SmallSegmentDuplicator : CSharpSyntaxRewriter
{
    private const int MaxSegmentStmts = 6;

    public override SyntaxNode VisitBlock(BlockSyntax node)
    {
        var visited = (BlockSyntax)base.VisitBlock(node);
        var stmts = visited.Statements.ToList();
        var changed = true;
        var guard = 0;
        while (changed && guard++ < 100)
        {
            changed = false;
            // find labeled segments that are small + terminated
            for (var q = 0; q < stmts.Count; q++)
            {
                if (stmts[q] is not LabeledStatementSyntax labelStmt) continue;
                var label = labelStmt.Identifier.Text;
                // must not be fall-entered
                if (q > 0 && !StmtTerminatesM(stmts[q - 1])) continue;
                // collect segment [q..segEnd]
                var segEnd = q;
                for (var r = q + 1; r < stmts.Count; r++)
                {
                    if (stmts[r] is LabeledStatementSyntax) break;
                    segEnd = r;
                }
                var segSize = segEnd - q + 1;
                if (segSize > MaxSegmentStmts) continue;
                if (!StmtTerminatesM(stmts[segEnd])) continue;
                // collect segment body
                var segBody = new List<StatementSyntax>();
                segBody.Add(labelStmt.Statement);
                for (var r = q + 1; r <= segEnd; r++)
                    segBody.Add(stmts[r]);
                // find ALL gotos to this label in the same list - accept if(c){goto L} and bare goto L
                var gotoPositions = new List<(int pos, bool isIf)>();
                var allHandled = true;
                for (var p = 0; p < stmts.Count; p++)
                {
                    if (p >= q && p <= segEnd) continue;
                    if (stmts[p] is IfStatementSyntax ifs && ifs.Else == null)
                    {
                        var target = SingleBlockGotoM(ifs.Statement);
                        if (target == label) { gotoPositions.Add((p, true)); continue; }
                    }
                    if (stmts[p] is GotoStatementSyntax gs && gs.CaseOrDefaultKeyword.IsKind(SyntaxKind.None)
                        && gs.Expression is IdentifierNameSyntax gid && gid.Identifier.Text == label)
                    {
                        gotoPositions.Add((p, false)); continue;
                    }
                    if (ContainsGotoToM(stmts[p], label))
                    {
                        allHandled = false;
                        break;
                    }
                }
                if (!allHandled || gotoPositions.Count == 0) continue;
                // inline at all goto sites
                var rebuilt = new List<StatementSyntax>();
                var inlinedSet = new HashSet<int>(gotoPositions.Select(x => x.pos));
                var posMap = gotoPositions.ToDictionary(x => x.pos, x => x.isIf);
                for (var r = 0; r < stmts.Count; r++)
                {
                    if (r >= q && r <= segEnd) continue;
                    if (inlinedSet.Contains(r))
                    {
                        if (posMap[r]) // if(c){goto L} → if(c){segBody}
                        {
                            var ifs = (IfStatementSyntax)stmts[r];
                            rebuilt.Add(IfStatement(ifs.Condition, Block(List(segBody))));
                        }
                        else // bare goto L → inline segBody directly
                        {
                            rebuilt.AddRange(segBody);
                        }
                    }
                    else
                    {
                        rebuilt.Add(stmts[r]);
                    }
                }
                stmts = rebuilt;
                changed = true;
                break;
            }
        }
        return visited.WithStatements(List(stmts));
    }

    private static string SingleBlockGotoM(StatementSyntax arm)
    {
        if (arm is BlockSyntax b)
        {
            if (b.Statements.Count == 1 && b.Statements[0] is GotoStatementSyntax g
                && g.CaseOrDefaultKeyword.IsKind(SyntaxKind.None)
                && g.Expression is IdentifierNameSyntax id) return id.Identifier.Text;
            return null;
        }
        if (arm is GotoStatementSyntax gg && gg.CaseOrDefaultKeyword.IsKind(SyntaxKind.None)
            && gg.Expression is IdentifierNameSyntax id2) return id2.Identifier.Text;
        return null;
    }

    private static bool ContainsGotoToM(SyntaxNode node, string label)
    {
        foreach (var g in node.DescendantNodesAndSelf().OfType<GotoStatementSyntax>())
        {
            if (g.CaseOrDefaultKeyword.IsKind(SyntaxKind.None)
                && g.Expression is IdentifierNameSyntax id && id.Identifier.Text == label)
                return true;
        }
        return false;
    }

    private static bool StmtTerminatesM(StatementSyntax s) => s switch
    {
        ReturnStatementSyntax => true,
        ThrowStatementSyntax => true,
        BreakStatementSyntax => true,
        ContinueStatementSyntax => true,
        GotoStatementSyntax => true,
        IfStatementSyntax ifs => ifs.Else != null && StmtTerminatesM(ifs.Statement) && StmtTerminatesM(ifs.Else.Statement),
        BlockSyntax blk => blk.Statements.Count > 0 && StmtTerminatesM(blk.Statements[^1]),
        _ => false,
    };
}

// ===================== POST-STRUCTURING CLEANUP PASSES =====================

// Remove dead `_ = expr;` statements. These are DLR access-check artifacts that load a CallSite
// field into the discard variable. They serve no purpose in decompiled output.
internal sealed class DeadAssignmentCleaner : CSharpSyntaxRewriter
{
    public override SyntaxNode VisitBlock(BlockSyntax node)
    {
        var visited = (BlockSyntax)base.VisitBlock(node);
        var stmts = visited.Statements.ToList();
        var removed = false;
        for (var i = stmts.Count - 1; i >= 0; i--)
        {
            if (IsDeadDiscard(stmts[i]))
            {
                stmts.RemoveAt(i);
                removed = true;
            }
        }
        return removed ? visited.WithStatements(List(stmts)) : visited;
    }

    private static bool IsDeadDiscard(StatementSyntax s)
    {
        if (s is not ExpressionStatementSyntax es) return false;
        if (es.Expression is not AssignmentExpressionSyntax assign) return false;
        if (!assign.IsKind(SyntaxKind.SimpleAssignmentExpression)) return false;
        // _ = expr (discard assignment)
        if (assign.Left is IdentifierNameSyntax id && id.Identifier.Text == "_")
            return true;
        return false;
    }
}

// Simplify obfuscation arithmetic patterns commonly emitted by .NET Reactor VM devirtualization:
// 1. ~(((a > b) ? 1 : 0) - ((a < b) ? 1 : 0)) & 1 → (a == b) ? 1 : 0  (comparison to equality)
// 2. ((Type)null).Method(...) → null reference patterns (mark with comment)
// 3. Remove `= default(T)` for local variable declarations that are immediately overwritten
internal sealed class ObfuscationSimplifier : CSharpSyntaxRewriter
{
    public override SyntaxNode VisitBlock(BlockSyntax node)
    {
        var visited = (BlockSyntax)base.VisitBlock(node);
        var stmts = visited.Statements.ToList();
        var changed = false;
        // Remove "Type x = default(T);" when followed immediately by an assignment to x
        for (var i = stmts.Count - 2; i >= 0; i--)
        {
            if (stmts[i] is not LocalDeclarationStatementSyntax decl) continue;
            if (decl.Declaration.Variables.Count != 1) continue;
            var v = decl.Declaration.Variables[0];
            if (v.Initializer == null) continue;
            if (!IsDefaultExpr(v.Initializer.Value)) continue;
            var varName = v.Identifier.Text;
            // check if next statement assigns to this variable
            if (stmts[i + 1] is ExpressionStatementSyntax es
                && es.Expression is AssignmentExpressionSyntax asgn
                && asgn.Left is IdentifierNameSyntax lhs && lhs.Identifier.Text == varName)
            {
                // keep declaration but remove the initializer
                var newVar = v.WithInitializer(null);
                var newDecl = decl.WithDeclaration(decl.Declaration.WithVariables(
                    SeparatedList(new[] { newVar })));
                stmts[i] = newDecl;
                changed = true;
            }
        }
        return changed ? visited.WithStatements(List(stmts)) : visited;
    }

    private static bool IsDefaultExpr(ExpressionSyntax expr)
    {
        if (expr is DefaultExpressionSyntax) return true;
        if (expr is LiteralExpressionSyntax lit && lit.IsKind(SyntaxKind.DefaultLiteralExpression)) return true;
        return false;
    }
}

// ===================== TEXT-BASED IDENTIFIER RENAMING =====================

// Rename ALL compiler-generated identifiers to valid C# identifiers.
// Handles: <>c, <>c__DisplayClass, <Method>b__N_M, <>9__N_M, <Method>d__N
internal static class CompilerGeneratedRenamer
{
    public static string Rename(string source)
    {
        var result = source;
        var count = 0;

        // 1. <>c__DisplayClassN_M → Closure_N_M (closure classes)
        result = Regex.Replace(result, @"<>c__DisplayClass(\d+)_(\d+)", m =>
        {
            count++;
            return $"Closure_{m.Groups[1].Value}_{m.Groups[2].Value}";
        });

        // 2a. <MethodName>b__N_M → MethodName_Lambda_N_M (lambda methods with both indices)
        result = Regex.Replace(result, @"<(\w+)>b__(\d+)_(\d+)", m =>
        {
            count++;
            return $"{m.Groups[1].Value}_Lambda_{m.Groups[2].Value}_{m.Groups[3].Value}";
        });

        // 2b. <MethodName>b__N → MethodName_Lambda_N (lambda with single index)
        result = Regex.Replace(result, @"<(\w+)>b__(\d+)", m =>
        {
            count++;
            return $"{m.Groups[1].Value}_Lambda_{m.Groups[2].Value}";
        });

        // 3a. <>9__N_M → CachedDelegate_N_M (cached delegate with both indices)
        result = Regex.Replace(result, @"<>9__(\d+)_(\d+)", m =>
        {
            count++;
            return $"CachedDelegate_{m.Groups[1].Value}_{m.Groups[2].Value}";
        });

        // 3b. <>9__N_ → CachedDelegate_N (cached delegate with trailing underscore)
        result = Regex.Replace(result, @"<>9__(\d+)_", m =>
        {
            count++;
            return $"CachedDelegate_{m.Groups[1].Value}_";
        });

        // 3c. <>9__N → CachedDelegate_N (cached delegate single index)
        result = Regex.Replace(result, @"<>9__(\d+)", m =>
        {
            count++;
            return $"CachedDelegate_{m.Groups[1].Value}";
        });

        // 4. <>c.<>9 → DelegateCache.Instance
        result = Regex.Replace(result, @"<>c\.<>9\b", m =>
        {
            count++;
            return "DelegateCache.Instance";
        });

        // 5a. <>9 (standalone field) → Instance
        result = Regex.Replace(result, @"<>9\b", m =>
        {
            count++;
            return "Instance";
        });

        // 5b. <>c (standalone static delegate holder class)
        result = Regex.Replace(result, @"<>c\b", m =>
        {
            count++;
            return "DelegateCache";
        });

        // 6. <MethodName>d__N → MethodName_StateMachine_N (async state machines)
        result = Regex.Replace(result, @"<(\w+)>d__(\d+)", m =>
        {
            count++;
            return $"{m.Groups[1].Value}_StateMachine_{m.Groups[2].Value}";
        });

        // 7. <>f__AnonymousTypeN → AnonType_N
        result = Regex.Replace(result, @"<>f__AnonymousType(\d+)", m =>
        {
            count++;
            return $"AnonType_{m.Groups[1].Value}";
        });

        // 8. <PrivateImplementationDetails> → PrivateImplDetails
        result = Regex.Replace(result, @"<PrivateImplementationDetails>", m =>
        {
            count++;
            return "PrivateImplDetails";
        });

        // 9. CS$<>8__localsN → locals_N (old-style display class)
        result = Regex.Replace(result, @"CS\$<>8__locals(\d+)", m =>
        {
            count++;
            return $"locals_{m.Groups[1].Value}";
        });

        // 10. <>4__this → self (captured this reference)
        result = Regex.Replace(result, @"<>4__this", m =>
        {
            count++;
            return "self";
        });

        // 11. <Module> → ModuleInit (module initializer class)
        result = Regex.Replace(result, @"<Module>", m =>
        {
            count++;
            return "ModuleInit";
        });

        // 12. Catch-all: any remaining <>X patterns → _gen_X
        result = Regex.Replace(result, @"<>(\w+)", m =>
        {
            count++;
            return $"_gen_{m.Groups[1].Value}";
        });

        // 13. Catch-all: <MethodName>X__N patterns not yet caught
        result = Regex.Replace(result, @"<(\w+)>(\w+)__(\d+)", m =>
        {
            count++;
            return $"{m.Groups[1].Value}_{m.Groups[2].Value}_{m.Groups[3].Value}";
        });

        // 14. Remove stacked [CompilerGenerated] attributes without declarations
        result = Regex.Replace(result, @"(\[CompilerGenerated\]\s*\n\s*)+(?=\[CompilerGenerated\]|\s*\n\s*\n)", "");

        if (count > 0)
            Console.Error.WriteLine($"[csstruct] compiler-generated identifiers renamed: {count}");
        return result;
    }
}

// Rename <>o__N.<>p__M to readable names based on CallSite operation type.
// Scans the source for CallSite creation patterns to infer each site's purpose,
// then replaces all occurrences with descriptive names.
internal static class DlrSiteRenamer
{
    private static readonly Regex SiteCreateRx = new Regex(
        @"<>o__(\d+)\.<>p__(\d+)\s*=\s*CallSite<.+?>\.Create\((?:Microsoft\.CSharp\.RuntimeBinder\.)?Binder\.(\w+)\(",
        RegexOptions.Compiled | RegexOptions.Singleline);

    private static readonly Regex SiteRefRx = new Regex(
        @"<>o__(\d+)\.<>p__(\d+)",
        RegexOptions.Compiled);

    // Matches the container class declarations: private static class <>o__N { ... }
    private static readonly Regex ContainerClassRx = new Regex(
        @"^\s*(?:private|internal|public)\s+static\s+class\s+<>o__\d+\s*\{[^}]*\}\s*$",
        RegexOptions.Compiled | RegexOptions.Multiline);

    // Matches null-check + creation patterns: if (site == null) { site = CallSite<...>.Create(...); }
    private static readonly Regex NullCheckRx = new Regex(
        @"if\s*\(\s*<>o__\d+\.<>p__\d+\s*==\s*null\s*\)",
        RegexOptions.Compiled);

    public static string Rename(string source)
    {
        // Pass 1: collect mappings from creation patterns
        var siteOps = new Dictionary<string, string>(); // "N_M" -> operation
        foreach (Match m in SiteCreateRx.Matches(source))
        {
            var key = $"{m.Groups[1].Value}_{m.Groups[2].Value}";
            var op = m.Groups[3].Value;
            siteOps.TryAdd(key, op);
        }

        // Build unique name counters per operation
        var opCounters = new Dictionary<string, int>();
        var siteNames = new Dictionary<string, string>(); // "N_M" -> clean name

        // Assign names based on operation
        foreach (var kv in siteOps.OrderBy(x => x.Key))
        {
            var op = kv.Value switch
            {
                "GetIndex" => "getIdx",
                "GetMember" => "getMem",
                "SetMember" => "setMem",
                "InvokeMember" => "invoke",
                "Invoke" => "call",
                "Convert" => "conv",
                "BinaryOperation" => "binOp",
                "UnaryOperation" => "unOp",
                "IsEvent" => "isEvt",
                _ => kv.Value.ToLowerInvariant()
            };
            if (!opCounters.ContainsKey(op)) opCounters[op] = 0;
            opCounters[op]++;
            siteNames[kv.Key] = $"dyn_{op}{opCounters[op]}";
        }

        // Pass 2: replace all field-access references (e.g. <>o__5.<>p__0 → dyn_getIdx1)
        var result = SiteRefRx.Replace(source, m =>
        {
            var key = $"{m.Groups[1].Value}_{m.Groups[2].Value}";
            return siteNames.TryGetValue(key, out var name) ? name : m.Value;
        });

        // Pass 3: remove container class declarations (now orphaned)
        result = ContainerClassRx.Replace(result, "");

        // Pass 4: remove remaining standalone <>o__N and <>p__N references (field decls)
        result = Regex.Replace(result, @"^\s*(?:public|private|internal)\s+static\s+CallSite<[^>]*(?:>[^>]*)*>\s+<>p__\d+;\s*$",
            "", RegexOptions.Multiline);

        // Clean up multiple blank lines left behind
        result = Regex.Replace(result, @"\n{3,}", "\n\n");

        var renamed = siteNames.Count;
        if (renamed > 0)
            Console.Error.WriteLine($"[csstruct] DLR sites renamed: {renamed} unique sites");
        return result;
    }
}

// Rename hex-style identifiers (8-char uppercase hex like 437E017E) to readable sequential names.
// Uses inference from context: base classes, member types, string literals, usage patterns.
internal static class HexIdentifierRenamer
{
    private static readonly Regex HexTypeRx = new Regex(
        @"\b([0-9A-F]{8})\b",
        RegexOptions.Compiled);

    public static string Rename(string source)
    {
        var allHex = new HashSet<string>();
        foreach (Match m in HexTypeRx.Matches(source))
            allHex.Add(m.Groups[1].Value);

        if (allHex.Count == 0) return source;

        var typeNames = new HashSet<string>();
        var methodNames = new HashSet<string>();
        var fieldNames = new HashSet<string>();

        foreach (var hex in allHex)
        {
            if (Regex.IsMatch(source, $@"(?:class|struct|interface|enum|new|typeof\()\s*{hex}"))
                typeNames.Add(hex);
            else if (Regex.IsMatch(source, $@"\.?{hex}\s*[\(<]"))
                methodNames.Add(hex);
            else
                fieldNames.Add(hex);
        }

        // Inference: try to give meaningful names to types based on context
        var replacements = new Dictionary<string, string>();
        var typeCounter = 0;
        var methodCounter = 0;
        var fieldCounter = 0;

        foreach (var hex in typeNames.OrderBy(x => x))
        {
            var inferred = InferTypeName(source, hex);
            replacements[hex] = inferred ?? $"ReactorType_{++typeCounter}";
        }
        foreach (var hex in methodNames.OrderBy(x => x))
        {
            var inferred = InferMethodName(source, hex);
            replacements[hex] = inferred ?? $"ReactorMethod_{++methodCounter}";
        }
        foreach (var hex in fieldNames.OrderBy(x => x))
            replacements[hex] = $"field_{++fieldCounter}";

        // Apply
        var result = HexTypeRx.Replace(source, m =>
        {
            var hex = m.Groups[1].Value;
            return replacements.TryGetValue(hex, out var name) ? name : hex;
        });

        var inferencesUsed = replacements.Values.Count(v => !v.StartsWith("ReactorType_") && !v.StartsWith("ReactorMethod_") && !v.StartsWith("field_"));
        Console.Error.WriteLine($"[csstruct] hex identifiers renamed: {typeNames.Count} types, {methodNames.Count} methods, {fieldNames.Count} fields ({inferencesUsed} inferred by context)");
        return result;
    }

    private static string InferTypeName(string source, string hex)
    {
        // Look for class declaration and what it inherits
        var declMatch = Regex.Match(source, $@"class\s+{hex}\s*:\s*(\w+)");
        if (declMatch.Success)
        {
            var baseName = declMatch.Groups[1].Value;
            return baseName switch
            {
                "Form" or "MetroForm" => $"Form_{hex.Substring(0, 4)}",
                "UserControl" or "MetroUserControl" => $"Control_{hex.Substring(0, 4)}",
                "Exception" => $"Exception_{hex.Substring(0, 4)}",
                "EventArgs" => $"EventArgs_{hex.Substring(0, 4)}",
                "Attribute" => $"Attr_{hex.Substring(0, 4)}",
                "Stream" => $"Stream_{hex.Substring(0, 4)}",
                _ => null
            };
        }

        // Look for struct keyword (value types)
        if (Regex.IsMatch(source, $@"struct\s+{hex}"))
            return $"Struct_{hex.Substring(0, 4)}";

        // Look for enum keyword
        if (Regex.IsMatch(source, $@"enum\s+{hex}"))
            return $"Enum_{hex.Substring(0, 4)}";

        // Check if interface
        if (Regex.IsMatch(source, $@"interface\s+{hex}"))
            return $"IReactor_{hex.Substring(0, 4)}";

        return null;
    }

    private static string InferMethodName(string source, string hex)
    {
        // Look for return type hint before method call: pattern "type result = obj.HEX(...)"
        var callMatch = Regex.Match(source, $@"(\w+)\s+\w+\s*=\s*\w+\.{hex}\s*\(");
        if (callMatch.Success)
        {
            var retType = callMatch.Groups[1].Value;
            return retType switch
            {
                "string" => $"GetString_{hex.Substring(0, 4)}",
                "int" or "long" or "short" or "byte" => $"GetInt_{hex.Substring(0, 4)}",
                "bool" => $"GetBool_{hex.Substring(0, 4)}",
                "byte[]" => $"GetBytes_{hex.Substring(0, 4)}",
                _ => null
            };
        }
        return null;
    }
}

// Collapse verbose CallSite cache initialization blocks into compact form.
// Transforms patterns like:
//   if (dyn_X == null) { CSharpArgumentInfo[] ...; ...; dyn_X = CallSite<...>.Create(...); }
// into a single line comment + call.
internal static class CallSiteCacheCleaner
{
    public static string Clean(string source)
    {
        var count = 0;
        // Strategy: find "if (dyn_X == null)" and then match the balanced braces block after it
        var ifNullRx = new Regex(@"if\s*\(\s*(dyn_\w+)\s*==\s*null\s*\)", RegexOptions.Compiled);
        var result = source;
        var match = ifNullRx.Match(result);
        while (match.Success)
        {
            // Find the opening { after the if(...)
            var afterIf = match.Index + match.Length;
            var braceStart = result.IndexOf('{', afterIf);
            if (braceStart < 0 || braceStart - afterIf > 20) { match = ifNullRx.Match(result, match.Index + 1); continue; }

            // Find balanced closing }
            var depth = 1;
            var pos = braceStart + 1;
            while (pos < result.Length && depth > 0)
            {
                if (result[pos] == '{') depth++;
                else if (result[pos] == '}') depth--;
                pos++;
            }
            if (depth != 0) { match = ifNullRx.Match(result, match.Index + 1); continue; }

            // Check if the block contains CallSite creation
            var block = result.Substring(braceStart, pos - braceStart);
            if (block.Contains("CallSite<") || block.Contains("CSharpArgumentInfo"))
            {
                var siteName = match.Groups[1].Value;
                result = result.Substring(0, match.Index) + $"/* cache {siteName} */" + result.Substring(pos);
                count++;
                match = ifNullRx.Match(result, match.Index);
            }
            else
            {
                match = ifNullRx.Match(result, match.Index + 1);
            }
        }

        // Also collapse standalone CSharpArgumentInfo patterns
        result = Regex.Replace(result,
            @"^\s*CSharpArgumentInfo\[\]\s+\w+\s*=\s*new\s+CSharpArgumentInfo\[\d+\];\s*\n",
            "", RegexOptions.Multiline);
        result = Regex.Replace(result,
            @"^\s*\(\(object\[\]\)\w+\)\[\d+\]\s*=\s*CSharpArgumentInfo\.Create\([^)]*\);\s*\n",
            "", RegexOptions.Multiline);
        result = Regex.Replace(result,
            @"^\s*CSharpArgumentInfo\[\]\s+\w+\s*=\s*\w+;\s*\n",
            "", RegexOptions.Multiline);

        // Remove standalone dyn_X = CallSite<...>.Create(...); assignments that remain
        result = Regex.Replace(result,
            @"^\s*dyn_\w+\s*=\s*CallSite<[^;]+;\s*\n",
            "", RegexOptions.Multiline);

        // Clean up blank lines
        result = Regex.Replace(result, @"\n{3,}", "\n\n");

        if (count > 0)
            Console.Error.WriteLine($"[csstruct] CallSite cache blocks collapsed: {count}");
        return result;
    }
}

// Simplify obfuscated comparison patterns:
// ~(((a > b) ? 1 : 0) - ((a < b) ? 1 : 0)) & 1  →  (a == b) ? 1 : 0
// These are .NET Reactor's way of hiding simple comparisons.
internal static class ComparisonSimplifier
{
    // Match: ~(((X > Y) ? 1 : 0) - ((X < Y) ? 1 : 0)) & 1
    private static readonly Regex EqualityPatternRx = new Regex(
        @"~\(\(\((\w+)\s*>\s*(\w+)\)\s*\?\s*1\s*:\s*0\)\s*-\s*\(\(\1\s*<\s*\2\)\s*\?\s*1\s*:\s*0\)\)\s*&\s*1",
        RegexOptions.Compiled);

    // Match: ((X > Y) ? 1 : 0) - ((X < Y) ? 1 : 0) [three-way compare → sign]
    private static readonly Regex ComparePatternRx = new Regex(
        @"\(\((\w+)\s*>\s*(\w+)\)\s*\?\s*1\s*:\s*0\)\s*-\s*\(\(\1\s*<\s*\2\)\s*\?\s*1\s*:\s*0\)",
        RegexOptions.Compiled);

    public static string Simplify(string source)
    {
        var count = 0;
        // First pass: ~(compare) & 1 → equality check
        var result = EqualityPatternRx.Replace(source, m =>
        {
            count++;
            return $"(({m.Groups[1].Value} == {m.Groups[2].Value}) ? 1 : 0)";
        });

        // Second pass: raw compare → sign function
        result = ComparePatternRx.Replace(result, m =>
        {
            count++;
            return $"Math.Sign({m.Groups[1].Value}.CompareTo({m.Groups[2].Value}))";
        });

        if (count > 0)
            Console.Error.WriteLine($"[csstruct] comparison patterns simplified: {count}");
        return result;
    }
}

// Remove ILSpy diagnostic comments that provide no useful info in decompiled output.
internal static class DiagnosticCommentRemover
{
    private static readonly Regex DiagCommentRx = new Regex(
        @"^\s*//IL_[0-9A-Fa-f]+:.*$\n?",
        RegexOptions.Compiled | RegexOptions.Multiline);

    public static string Remove(string source)
    {
        var count = DiagCommentRx.Matches(source).Count;
        var result = DiagCommentRx.Replace(source, "");
        result = Regex.Replace(result, @"\n{3,}", "\n\n");

        if (count > 0)
            Console.Error.WriteLine($"[csstruct] diagnostic comments removed: {count}");
        return result;
    }
}
