using System.Collections;
using System.Text;
using System.Text.RegularExpressions;
using System.Xml;
using System.Xml.Linq;
using System.Xml.XPath;
using AppCapsule.Core.Adapters;
using AppCapsule.Core.Diff;
using AppCapsule.Core.Paths;
using AppCapsule.Core.Security;
using AppCapsule.Core.Sources;
using AppCapsule.Core.Vault;

namespace AppCapsule.Core.Primitives;

/// <summary>
/// Extracts XPath-matched XML nodes and merges them into target XML documents on restore
/// while preserving comments, siblings, uncaptured sections, and live target secrets.
/// </summary>
public sealed partial class XmlXPathPrimitive : IAdapterPrimitive
{
    private static readonly string[] IdentityAttributeNames = ["name", "key", "id"];

    [GeneratedRegex(@"^<\?xml[^?]*\?>\r?\n?", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex XmlDeclarationRegex();

    private readonly ChannelResolver _channelResolver = new();
    private readonly PathTokenizer _pathTokenizer = new();
    private readonly VolumeRemapper _volumeRemapper = new();
    private readonly SecretScanner _secretScanner = new();

    public PrimitiveType Type => PrimitiveType.XmlXPath;

    public Task<PrimitiveCaptureResult> CaptureAsync(
        AdapterManifest manifest,
        AdapterItem item,
        ICaptureSource source,
        TokenizationContext tokenization,
        CancellationToken ct)
    {
        ArgumentNullException.ThrowIfNull(manifest);
        ArgumentNullException.ThrowIfNull(item);
        ArgumentNullException.ThrowIfNull(source);
        ArgumentNullException.ThrowIfNull(tokenization);
        ct.ThrowIfCancellationRequested();

        if (!PrimitiveSupport.TryResolveItemSourcePath(
                manifest,
                item,
                source,
                _channelResolver,
                out var resolvedPath,
                out var channelResolution) ||
            !source.FileExists(resolvedPath))
        {
            return Task.FromResult(new PrimitiveCaptureResult());
        }

        string rawXml;
        using (var stream = source.OpenRead(resolvedPath))
        {
            rawXml = PrimitiveSupport.ReadAllTextDetectEncoding(stream, out _);
        }

        if (string.IsNullOrWhiteSpace(rawXml))
        {
            return Task.FromResult(new PrimitiveCaptureResult());
        }

        var sourceDoc = XDocument.Parse(rawXml, LoadOptions.None);
        if (sourceDoc.Root is null)
        {
            return Task.FromResult(new PrimitiveCaptureResult());
        }

        var extractedRoot = ExtractMatchedNodes(sourceDoc, item.XPaths);
        if (extractedRoot is null)
        {
            return Task.FromResult(new PrimitiveCaptureResult());
        }

        var extractedDoc = new XDocument(sourceDoc.Declaration, extractedRoot);
        var renderedXml = RenderXml(extractedDoc, XmlDeclarationRegex().Match(rawXml).Value);
        var logicalPath = PrimitiveSupport.BuildLogicalPath(
            manifest,
            channelResolution,
            resolvedPath,
            tokenization,
            _pathTokenizer);

        var checklist = new List<string>();
        var (processedText, containsSecrets, referencedVolumes) = PrimitiveSupport.ProcessCapturedStructuredText(
            renderedXml,
            SecretScanFormat.Xml,
            logicalPath,
            item.RewritePaths,
            _secretScanner,
            _pathTokenizer,
            tokenization,
            checklist);

        var payload = new CapturedPayload(
            item.Id,
            logicalPath,
            EntryKind.File,
            Encoding.UTF8.GetBytes(processedText),
            SemanticFormat.Xml,
            ContainsSecretsScrubbed: containsSecrets);

        return Task.FromResult(new PrimitiveCaptureResult
        {
            Payloads = [payload],
            Checklist = checklist.AsReadOnly(),
            ReferencedVolumes = referencedVolumes
        });
    }

    public Task<RestoreStageResult> StageRestoreAsync(
        AdapterManifest manifest,
        AdapterItem item,
        IReadOnlyList<CapturedPayload> payloads,
        ICaptureSource targetSource,
        IReadOnlyDictionary<string, string> volumeRoots,
        CancellationToken ct)
    {
        ArgumentNullException.ThrowIfNull(manifest);
        ArgumentNullException.ThrowIfNull(item);
        ArgumentNullException.ThrowIfNull(payloads);
        ArgumentNullException.ThrowIfNull(targetSource);
        ArgumentNullException.ThrowIfNull(volumeRoots);
        ct.ThrowIfCancellationRequested();

        var writes = new List<StagedFileWrite>();
        var unresolvedVolumes = new List<string>();
        var warnings = new List<string>();

        foreach (var payload in payloads)
        {
            ct.ThrowIfCancellationRequested();

            if (!PrimitiveSupport.TryResolveTargetPath(
                    manifest,
                    item,
                    payload.LogicalPath,
                    targetSource,
                    _channelResolver,
                    _volumeRemapper,
                    volumeRoots,
                    unresolvedVolumes,
                    warnings,
                    out var targetPath))
            {
                continue;
            }

            var capturedXml = Encoding.UTF8.GetString(payload.ContentBytes);
            capturedXml = PrimitiveSupport.DetokenizeCapturedContentIfNeeded(
                capturedXml,
                item.RewritePaths,
                targetSource,
                _volumeRemapper,
                volumeRoots,
                unresolvedVolumes);

            string finalXml;
            if (item.EffectiveRestoreMode == RestoreMode.Merge && targetSource.FileExists(targetPath))
            {
                string targetXml;
                using (var stream = targetSource.OpenRead(targetPath))
                {
                    targetXml = PrimitiveSupport.ReadAllTextDetectEncoding(stream, out _);
                }

                finalXml = MergeXmlDocuments(targetXml, capturedXml, item.XPaths);
            }
            else
            {
                finalXml = StripScrubbedSentinelsFromXml(capturedXml);
            }

            writes.Add(new StagedFileWrite(
                targetPath,
                Encoding.UTF8.GetBytes(finalXml),
                payload.LogicalPath,
                item.EffectiveRestoreMode));
        }

        return Task.FromResult(new RestoreStageResult
        {
            FileWrites = writes.AsReadOnly(),
            UnresolvedVolumeAliases = unresolvedVolumes.AsReadOnly(),
            Warnings = warnings.AsReadOnly()
        });
    }

    internal static string StripScrubbedSentinelsFromXml(string capturedXml)
    {
        var capturedDoc = XDocument.Parse(capturedXml, LoadOptions.PreserveWhitespace);
        if (capturedDoc.Root is not null)
        {
            StripScrubSentinels(capturedDoc.Root);
        }

        return RenderXml(capturedDoc, XmlDeclarationRegex().Match(capturedXml).Value);
    }

    private static XElement? ExtractMatchedNodes(XDocument doc, IReadOnlyList<string> xpaths)
    {
        if (doc.Root is null)
        {
            return null;
        }

        if (xpaths.Count == 0)
        {
            return new XElement(doc.Root);
        }

        var sparseRoot = new XElement(doc.Root.Name, doc.Root.Attributes().Where(static a => a.IsNamespaceDeclaration));
        var sourceToSparse = new Dictionary<XElement, XElement>(ReferenceEqualityComparer.Instance)
        {
            [doc.Root] = sparseRoot
        };
        var matchedAnything = false;

        foreach (var xpath in xpaths)
        {
            if (string.IsNullOrWhiteSpace(xpath))
            {
                continue;
            }

            var evaluated = doc.XPathEvaluate(xpath);
            if (evaluated is not IEnumerable enumerable || evaluated is string)
            {
                continue;
            }

            foreach (var obj in enumerable)
            {
                switch (obj)
                {
                    case XElement element:
                        EnsureSparseElement(element, sourceToSparse, copyFullContent: true);
                        matchedAnything = true;
                        break;

                    case XAttribute attr when attr.Parent is not null:
                        var owner = EnsureSparseElement(attr.Parent, sourceToSparse, copyFullContent: false);
                        owner.SetAttributeValue(attr.Name, attr.Value);
                        matchedAnything = true;
                        break;
                }
            }
        }

        return matchedAnything ? sparseRoot : null;
    }

    private static XElement EnsureSparseElement(
        XElement sourceElement,
        Dictionary<XElement, XElement> sourceToSparse,
        bool copyFullContent)
    {
        var chain = GetAncestorChainFromRoot(sourceElement);
        if (chain.Count == 0)
        {
            return sourceElement;
        }

        if (chain.Count == 1)
        {
            var sparseRoot = sourceToSparse[sourceElement];
            if (copyFullContent)
            {
                if (!sparseRoot.HasElements && !sparseRoot.Attributes().Any(static a => !a.IsNamespaceDeclaration))
                {
                    sparseRoot.ReplaceAttributes(sourceElement.Attributes());
                    sparseRoot.ReplaceNodes(sourceElement.Nodes().Select(static n => n switch
                    {
                        XElement el => new XElement(el),
                        XText txt => new XText(txt),
                        XComment cmt => new XComment(cmt),
                        _ => n
                    }));
                    RegisterClonedSubtree(sourceElement, sparseRoot, sourceToSparse);
                }
                else
                {
                    MergeElementRecursive(sparseRoot, sourceElement);
                }
            }

            return sparseRoot;
        }

        for (var i = 1; i < chain.Count; i++)
        {
            var srcNode = chain[i];
            var isTargetLeaf = i == chain.Count - 1;

            if (sourceToSparse.TryGetValue(srcNode, out var existingSparse))
            {
                if (isTargetLeaf && copyFullContent)
                {
                    MergeElementRecursive(existingSparse, srcNode);
                }

                continue;
            }

            var parentSparse = sourceToSparse[chain[i - 1]];
            if (isTargetLeaf && copyFullContent)
            {
                var fullClone = new XElement(srcNode);
                parentSparse.Add(fullClone);
                RegisterClonedSubtree(srcNode, fullClone, sourceToSparse);
            }
            else
            {
                var shell = CreateShellElement(srcNode);
                parentSparse.Add(shell);
                sourceToSparse[srcNode] = shell;
            }
        }

        return sourceToSparse[sourceElement];
    }

    private static void RegisterClonedSubtree(
        XElement sourceNode,
        XElement clonedNode,
        Dictionary<XElement, XElement> sourceToSparse)
    {
        sourceToSparse[sourceNode] = clonedNode;
        using var srcEnum = sourceNode.Elements().GetEnumerator();
        using var cloneEnum = clonedNode.Elements().GetEnumerator();
        while (srcEnum.MoveNext() && cloneEnum.MoveNext())
        {
            RegisterClonedSubtree(srcEnum.Current, cloneEnum.Current, sourceToSparse);
        }
    }

    private static XElement CreateShellElement(XElement sourceNode)
    {
        var shell = new XElement(sourceNode.Name);
        var identityAttr = GetIdentityAttribute(sourceNode);
        if (identityAttr is not null)
        {
            shell.SetAttributeValue(identityAttr.Name, identityAttr.Value);
        }

        return shell;
    }

    internal static string MergeXmlDocuments(string targetXml, string capturedXml, IReadOnlyList<string> xpaths)
    {
        var targetDoc = XDocument.Parse(targetXml, LoadOptions.PreserveWhitespace);
        var capturedDoc = XDocument.Parse(capturedXml, LoadOptions.None);

        if (targetDoc.Root is null || capturedDoc.Root is null)
        {
            return targetXml;
        }

        if (xpaths.Count > 0)
        {
            foreach (var xpath in xpaths)
            {
                if (string.IsNullOrWhiteSpace(xpath))
                {
                    continue;
                }

                var capturedMatches = EvaluateXPathNodes(capturedDoc, xpath);
                var targetMatches = EvaluateXPathNodes(targetDoc, xpath);
                var targetElements = targetMatches.OfType<XElement>().ToList();
                var targetAttributes = targetMatches.OfType<XAttribute>().ToList();

                var unkeyedElementOrdinals = new Dictionary<XName, int>();
                var unkeyedAttributeOrdinals = new Dictionary<XName, int>();

                foreach (var capObj in capturedMatches)
                {
                    if (capObj is XAttribute capAttr && capAttr.Parent is not null)
                    {
                        var capParentIdAttr = GetIdentityAttribute(capAttr.Parent);
                        var attrOrdinal = 0;
                        if (capParentIdAttr is null)
                        {
                            attrOrdinal = unkeyedAttributeOrdinals.GetValueOrDefault(capAttr.Name);
                            unkeyedAttributeOrdinals[capAttr.Name] = attrOrdinal + 1;
                        }

                        if (string.Equals(capAttr.Value, SecretScanner.ScrubSentinel, StringComparison.Ordinal))
                        {
                            continue;
                        }

                        XAttribute? targetAttrMatch;
                        if (capParentIdAttr is not null)
                        {
                            targetAttrMatch = targetAttributes.FirstOrDefault(a =>
                                a.Name == capAttr.Name &&
                                a.Parent is not null &&
                                a.Parent.Name == capAttr.Parent.Name &&
                                string.Equals(a.Parent.Attribute(capParentIdAttr.Name)?.Value, capParentIdAttr.Value, StringComparison.Ordinal));
                        }
                        else
                        {
                            var unkeyedTargets = targetAttributes
                                .Where(a => a.Name == capAttr.Name &&
                                            a.Parent is not null &&
                                            GetIdentityAttribute(a.Parent) is null)
                                .ToList();
                            targetAttrMatch = attrOrdinal < unkeyedTargets.Count
                                ? unkeyedTargets[attrOrdinal]
                                : null;
                        }

                        if (targetAttrMatch?.Parent is not null)
                        {
                            targetAttrMatch.Value = capAttr.Value;
                        }
                        else
                        {
                            var ownerInTarget = ResolveOrEnsureTargetElement(targetDoc.Root, capAttr.Parent, createIfMissing: true)!;
                            ownerInTarget.SetAttributeValue(capAttr.Name, capAttr.Value);
                        }
                    }
                    else if (capObj is XElement capElement)
                    {
                        ApplyCapturedElementToTarget(
                            targetDoc.Root,
                            targetElements,
                            capElement,
                            unkeyedElementOrdinals);
                    }
                }
            }
        }
        else
        {
            MergeElementRecursive(targetDoc.Root, capturedDoc.Root);
        }

        var declarationPrefix = XmlDeclarationRegex().Match(targetXml).Value;
        return RenderXml(targetDoc, declarationPrefix);
    }

    private static void ApplyCapturedElementToTarget(
        XElement targetRoot,
        List<XElement> targetMatches,
        XElement capturedElement,
        Dictionary<XName, int> unkeyedOrdinals)
    {
        if (capturedElement.Parent is null)
        {
            MergeElementRecursive(targetRoot, capturedElement);
            return;
        }

        XElement? matchedTarget = null;
        var capIdAttr = GetIdentityAttribute(capturedElement);
        if (capIdAttr is not null)
        {
            matchedTarget = targetMatches.FirstOrDefault(t =>
                t.Name == capturedElement.Name &&
                string.Equals(t.Attribute(capIdAttr.Name)?.Value, capIdAttr.Value, StringComparison.Ordinal));
        }
        else
        {
            var ordinal = unkeyedOrdinals.GetValueOrDefault(capturedElement.Name);
            unkeyedOrdinals[capturedElement.Name] = ordinal + 1;

            var unkeyedTargets = targetMatches
                .Where(t => t.Name == capturedElement.Name && GetIdentityAttribute(t) is null)
                .ToList();

            if (ordinal < unkeyedTargets.Count)
            {
                matchedTarget = unkeyedTargets[ordinal];
            }
        }

        if (matchedTarget is not null)
        {
            MergeElementRecursive(matchedTarget, capturedElement);
            return;
        }

        var targetParent = ResolveOrEnsureTargetElement(targetRoot, capturedElement.Parent, createIfMissing: true)!;
        var cloned = new XElement(capturedElement);
        StripScrubSentinels(cloned);
        if (cloned.HasAttributes || cloned.HasElements || !string.IsNullOrEmpty(cloned.Value))
        {
            targetParent.Add(cloned);
        }
    }

    private static void MergeElementRecursive(XElement targetElement, XElement capturedElement)
    {
        foreach (var capAttr in capturedElement.Attributes())
        {
            if (string.Equals(capAttr.Value, SecretScanner.ScrubSentinel, StringComparison.Ordinal))
            {
                continue;
            }

            targetElement.SetAttributeValue(capAttr.Name, capAttr.Value);
        }

        var capturedChildren = capturedElement.Elements().ToList();
        if (capturedChildren.Count == 0)
        {
            if (!targetElement.HasElements &&
                !string.Equals(capturedElement.Value, SecretScanner.ScrubSentinel, StringComparison.Ordinal))
            {
                targetElement.Value = capturedElement.Value;
            }

            return;
        }

        var unkeyedCounters = new Dictionary<XName, int>();
        foreach (var capChild in capturedChildren)
        {
            var idAttr = GetIdentityAttribute(capChild);
            XElement? existingTargetChild;

            if (idAttr is not null)
            {
                existingTargetChild = targetElement.Elements(capChild.Name).FirstOrDefault(e =>
                    string.Equals(e.Attribute(idAttr.Name)?.Value, idAttr.Value, StringComparison.Ordinal));
            }
            else
            {
                var idx = unkeyedCounters.GetValueOrDefault(capChild.Name);
                unkeyedCounters[capChild.Name] = idx + 1;
                var unkeyedTargets = targetElement.Elements(capChild.Name)
                    .Where(static e => GetIdentityAttribute(e) is null)
                    .ToList();
                existingTargetChild = idx < unkeyedTargets.Count ? unkeyedTargets[idx] : null;
            }

            if (existingTargetChild is not null)
            {
                MergeElementRecursive(existingTargetChild, capChild);
            }
            else
            {
                var cloned = new XElement(capChild);
                StripScrubSentinels(cloned);
                if (cloned.HasAttributes || cloned.HasElements || !string.IsNullOrEmpty(cloned.Value))
                {
                    targetElement.Add(cloned);
                }
            }
        }
    }

    private static XElement? ResolveOrEnsureTargetElement(
        XElement targetRoot,
        XElement sourceElement,
        bool createIfMissing)
    {
        var chain = GetAncestorChainFromRoot(sourceElement);
        var current = targetRoot;

        for (var i = 1; i < chain.Count; i++)
        {
            var capNode = chain[i];
            var capParent = chain[i - 1];
            var idAttr = GetIdentityAttribute(capNode);
            XElement? next;

            if (idAttr is not null)
            {
                next = current.Elements(capNode.Name).FirstOrDefault(e =>
                    string.Equals(e.Attribute(idAttr.Name)?.Value, idAttr.Value, StringComparison.Ordinal));
            }
            else
            {
                var unkeyedIndex = GetUnkeyedSameNameIndex(capParent, capNode);
                var targetUnkeyed = current.Elements(capNode.Name)
                    .Where(static e => GetIdentityAttribute(e) is null)
                    .ToList();
                next = unkeyedIndex < targetUnkeyed.Count ? targetUnkeyed[unkeyedIndex] : null;
            }

            if (next is null)
            {
                if (!createIfMissing)
                {
                    return null;
                }

                next = CreateShellElement(capNode);
                current.Add(next);
            }

            current = next;
        }

        return current;
    }

    private static int GetUnkeyedSameNameIndex(XElement parent, XElement targetChild)
    {
        var index = 0;
        foreach (var sibling in parent.Elements(targetChild.Name))
        {
            if (GetIdentityAttribute(sibling) is not null)
            {
                continue;
            }

            if (ReferenceEquals(sibling, targetChild))
            {
                return index;
            }

            index++;
        }

        return index;
    }

    private static XAttribute? GetIdentityAttribute(XElement element)
    {
        foreach (var attrName in IdentityAttributeNames)
        {
            var attr = element.Attributes().FirstOrDefault(a =>
                !a.IsNamespaceDeclaration &&
                string.Equals(a.Name.LocalName, attrName, StringComparison.OrdinalIgnoreCase));
            if (attr is not null && !string.IsNullOrWhiteSpace(attr.Value))
            {
                return attr;
            }
        }

        return null;
    }

    private static List<XElement> GetAncestorChainFromRoot(XElement element)
    {
        var chain = new List<XElement>();
        for (var curr = element; curr is not null; curr = curr.Parent)
        {
            chain.Add(curr);
        }

        chain.Reverse();
        return chain;
    }

    private static List<object> EvaluateXPathNodes(XDocument doc, string xpath)
    {
        var evaluated = doc.XPathEvaluate(xpath);
        if (evaluated is IEnumerable enumerable && evaluated is not string)
        {
            return enumerable.Cast<object>().ToList();
        }

        return [];
    }

    private static void StripScrubSentinels(XElement element)
    {
        foreach (var attr in element.Attributes().ToList())
        {
            if (string.Equals(attr.Value, SecretScanner.ScrubSentinel, StringComparison.Ordinal))
            {
                attr.Remove();
            }
        }

        foreach (var child in element.Elements().ToList())
        {
            StripScrubSentinels(child);
            if (!child.HasElements &&
                !child.HasAttributes &&
                string.Equals(child.Value, SecretScanner.ScrubSentinel, StringComparison.Ordinal))
            {
                child.Remove();
            }
        }
    }

    private static string RenderXml(XDocument doc, string? declarationPrefix)
    {
        var sb = new StringBuilder();
        if (!string.IsNullOrEmpty(declarationPrefix))
        {
            sb.Append(declarationPrefix);
        }

        var settings = new XmlWriterSettings
        {
            OmitXmlDeclaration = true,
            Indent = false
        };

        using (var writer = XmlWriter.Create(sb, settings))
        {
            doc.Save(writer);
        }

        return sb.ToString();
    }
}
