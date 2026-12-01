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
                var capturedDoc = XDocument.Parse(capturedXml, LoadOptions.PreserveWhitespace);
                if (capturedDoc.Root is not null)
                {
                    StripScrubSentinels(capturedDoc.Root);
                }

                finalXml = RenderXml(capturedDoc, XmlDeclarationRegex().Match(capturedXml).Value);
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
                        MergeElementIntoSparseTree(sparseRoot, element);
                        matchedAnything = true;
                        break;

                    case XAttribute attr when attr.Parent is not null:
                        MergeAttributeIntoSparseTree(sparseRoot, attr);
                        matchedAnything = true;
                        break;
                }
            }
        }

        return matchedAnything ? sparseRoot : null;
    }

    private static void MergeElementIntoSparseTree(XElement sparseRoot, XElement matchedElement)
    {
        var chain = GetAncestorChainFromRoot(matchedElement);
        if (chain.Count == 0)
        {
            return;
        }

        if (chain.Count == 1)
        {
            // Matched the root element itself.
            sparseRoot.ReplaceAll(matchedElement.Attributes(), matchedElement.Nodes());
            return;
        }

        var parent = EnsureContainerChain(sparseRoot, chain, chain.Count - 1);
        var cloned = new XElement(matchedElement);

        var existing = FindMatchingSibling(parent, cloned);
        if (existing is not null)
        {
            existing.ReplaceWith(cloned);
        }
        else
        {
            parent.Add(cloned);
        }
    }

    private static void MergeAttributeIntoSparseTree(XElement sparseRoot, XAttribute matchedAttr)
    {
        var owner = matchedAttr.Parent!;
        var chain = GetAncestorChainFromRoot(owner);
        if (chain.Count == 0)
        {
            return;
        }

        var targetOwner = chain.Count == 1
            ? sparseRoot
            : EnsureContainerChain(sparseRoot, chain, chain.Count);

        targetOwner.SetAttributeValue(matchedAttr.Name, matchedAttr.Value);
    }

    private static XElement EnsureContainerChain(XElement sparseRoot, List<XElement> chain, int depthExclusive)
    {
        var current = sparseRoot;
        for (var i = 1; i < depthExclusive; i++)
        {
            var sourceAncestor = chain[i];
            var match = FindMatchingContainer(current, sourceAncestor);
            if (match is null)
            {
                match = new XElement(sourceAncestor.Name);
                var identityAttr = GetIdentityAttribute(sourceAncestor);
                if (identityAttr is not null)
                {
                    match.SetAttributeValue(identityAttr.Name, identityAttr.Value);
                }

                current.Add(match);
            }

            current = match;
        }

        return current;
    }

    private static string MergeXmlDocuments(string targetXml, string capturedXml, IReadOnlyList<string> xpaths)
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

                foreach (var capObj in capturedMatches)
                {
                    if (capObj is XAttribute capAttr && capAttr.Parent is not null)
                    {
                        if (string.Equals(capAttr.Value, SecretScanner.ScrubSentinel, StringComparison.Ordinal))
                        {
                            continue;
                        }

                        var targetAttrMatch = targetMatches.OfType<XAttribute>().FirstOrDefault(a => a.Name == capAttr.Name);
                        if (targetAttrMatch?.Parent is not null)
                        {
                            targetAttrMatch.Value = capAttr.Value;
                        }
                        else
                        {
                            var ownerInTarget = EnsureTargetContainerFor(targetDoc.Root, capAttr.Parent);
                            ownerInTarget.SetAttributeValue(capAttr.Name, capAttr.Value);
                        }
                    }
                    else if (capObj is XElement capElement)
                    {
                        ApplyCapturedElementToTarget(targetDoc.Root, targetMatches.OfType<XElement>().ToList(), capElement);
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
        XElement capturedElement)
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
        else if (targetMatches.Count == 1 && targetMatches[0].Name == capturedElement.Name)
        {
            matchedTarget = targetMatches[0];
        }
        else
        {
            var parentInTarget = FindExistingContainerFor(targetRoot, capturedElement.Parent);
            if (parentInTarget is not null)
            {
                matchedTarget = FindMatchingSibling(parentInTarget, capturedElement);
            }
        }

        if (matchedTarget is not null)
        {
            MergeElementRecursive(matchedTarget, capturedElement);
            return;
        }

        var targetParent = EnsureTargetContainerFor(targetRoot, capturedElement.Parent);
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

        foreach (var capChild in capturedChildren)
        {
            var existingTargetChild = FindMatchingSibling(targetElement, capChild);
            if (existingTargetChild is not null)
            {
                MergeElementRecursive(existingTargetChild, capChild);
            }
            else
            {
                var cloned = new XElement(capChild);
                StripScrubSentinels(cloned);
                targetElement.Add(cloned);
            }
        }
    }

    private static XElement EnsureTargetContainerFor(XElement targetRoot, XElement sourceContainer)
    {
        var chain = GetAncestorChainFromRoot(sourceContainer);
        var current = targetRoot;
        for (var i = 1; i < chain.Count; i++)
        {
            var node = chain[i];
            var next = FindMatchingContainer(current, node);
            if (next is null)
            {
                next = new XElement(node.Name);
                var idAttr = GetIdentityAttribute(node);
                if (idAttr is not null)
                {
                    next.SetAttributeValue(idAttr.Name, idAttr.Value);
                }

                current.Add(next);
            }

            current = next;
        }

        return current;
    }

    private static XElement? FindExistingContainerFor(XElement targetRoot, XElement sourceContainer)
    {
        var chain = GetAncestorChainFromRoot(sourceContainer);
        var current = targetRoot;
        for (var i = 1; i < chain.Count; i++)
        {
            var next = FindMatchingContainer(current, chain[i]);
            if (next is null)
            {
                return null;
            }

            current = next;
        }

        return current;
    }

    private static XElement? FindMatchingContainer(XElement parent, XElement template)
    {
        var idAttr = GetIdentityAttribute(template);
        if (idAttr is not null)
        {
            return parent.Elements(template.Name).FirstOrDefault(e =>
                string.Equals(e.Attribute(idAttr.Name)?.Value, idAttr.Value, StringComparison.Ordinal));
        }

        return parent.Elements(template.Name).FirstOrDefault();
    }

    private static XElement? FindMatchingSibling(XElement parent, XElement candidate)
    {
        var idAttr = GetIdentityAttribute(candidate);
        if (idAttr is not null)
        {
            return parent.Elements(candidate.Name).FirstOrDefault(e =>
                string.Equals(e.Attribute(idAttr.Name)?.Value, idAttr.Value, StringComparison.Ordinal));
        }

        var sameNameElements = parent.Elements(candidate.Name).ToList();
        return sameNameElements.Count == 1 ? sameNameElements[0] : null;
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
