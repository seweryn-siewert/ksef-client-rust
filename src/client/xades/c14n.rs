//! Canonical XML 1.0 (inclusive, without comments) and Exclusive XML Canonicalization 1.0
//! (without comments, no InclusiveNamespaces prefix list) over a `roxmltree` document.
//!
//! Parsing is restricted: no DTD (so no external or custom entities), at most
//! [`MAX_XML_BYTES`] of input, [`MAX_NODES`] nodes and [`MAX_DEPTH`] levels of nesting.

use crate::client::error::KsefError;
use roxmltree::{Document, Node, NodeId, NodeType, ParsingOptions};
use std::collections::BTreeMap;

pub const MAX_XML_BYTES: usize = 1024 * 1024;
pub const MAX_NODES: u32 = 20_000;
pub const MAX_DEPTH: usize = 64;

pub const NS_DSIG: &str = "http://www.w3.org/2000/09/xmldsig#";
pub const NS_XADES: &str = "http://uri.etsi.org/01903/v1.3.2#";
const NS_XML: &str = "http://www.w3.org/XML/1998/namespace";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Mode {
    /// `http://www.w3.org/TR/2001/REC-xml-c14n-20010315`
    Inclusive,
    /// `http://www.w3.org/2001/10/xml-exc-c14n#`
    Exclusive,
}

fn xml_error(reason: &str) -> KsefError {
    KsefError::InvalidResponse(format!("XML rejected: {reason}"))
}

/// Parses XML with the restrictions described in the module documentation.
pub fn parse(xml: &str) -> Result<Document<'_>, KsefError> {
    if xml.len() > MAX_XML_BYTES {
        return Err(xml_error("document too large"));
    }
    let options = ParsingOptions {
        allow_dtd: false,
        nodes_limit: MAX_NODES,
    };
    let doc = Document::parse_with_options(xml, options).map_err(|e| {
        xml_error(match e {
            roxmltree::Error::DtdDetected => "DTD not allowed",
            roxmltree::Error::NodesLimitReached => "too many nodes",
            _ => "not well-formed",
        })
    })?;
    for node in doc.descendants() {
        if node.is_element() && node.ancestors().count() > MAX_DEPTH + 1 {
            return Err(xml_error("nesting too deep"));
        }
    }
    Ok(doc)
}

/// Qualified name of an element as written in the source (roxmltree keeps only expanded names).
fn element_qname<'a>(src: &'a str, node: Node) -> &'a str {
    let r = node.range();
    let s = &src[r.start + 1..r.end];
    let end = s
        .find(|c: char| c.is_ascii_whitespace() || c == '>' || c == '/')
        .unwrap_or(s.len());
    &s[..end]
}

fn prefix_of(qname: &str) -> &str {
    qname.split_once(':').map(|(p, _)| p).unwrap_or("")
}

/// In-scope namespaces of an element: prefix ("" = default) -> URI, without `xml`.
fn in_scope(node: Node) -> BTreeMap<String, String> {
    node.namespaces()
        .filter(|ns| ns.name() != Some("xml"))
        .map(|ns| (ns.name().unwrap_or("").to_string(), ns.uri().to_string()))
        .collect()
}

fn escape_attr(out: &mut String, v: &str) {
    for c in v.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '"' => out.push_str("&quot;"),
            '\t' => out.push_str("&#x9;"),
            '\n' => out.push_str("&#xA;"),
            '\r' => out.push_str("&#xD;"),
            c => out.push(c),
        }
    }
}

fn escape_text(out: &mut String, v: &str) {
    for c in v.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '\r' => out.push_str("&#xD;"),
            c => out.push(c),
        }
    }
}

struct Ctx<'a> {
    src: &'a str,
    mode: Mode,
    exclude: Option<NodeId>,
}

fn render_element(
    ctx: &Ctx,
    out: &mut String,
    node: Node,
    rendered: &BTreeMap<String, String>,
    apex: bool,
) {
    let qname = element_qname(ctx.src, node);
    let scope = in_scope(node);

    // Attributes: (namespace URI, local name) order; qualified names from the source.
    let mut attrs: Vec<(String, String, String, String)> = node
        .attributes()
        .map(|a| {
            (
                a.namespace().unwrap_or("").to_string(),
                a.name().to_string(),
                ctx.src[a.range_qname()].to_string(),
                a.value().to_string(),
            )
        })
        .collect();
    if apex && ctx.mode == Mode::Inclusive {
        // Inclusive C14N of a subset: xml:* attributes are inherited from ancestors.
        for anc in node.ancestors().skip(1).filter(|n| n.is_element()) {
            for a in anc.attributes().filter(|a| a.namespace() == Some(NS_XML)) {
                if !attrs.iter().any(|x| x.0 == NS_XML && x.1 == a.name()) {
                    attrs.push((
                        NS_XML.to_string(),
                        a.name().to_string(),
                        format!("xml:{}", a.name()),
                        a.value().to_string(),
                    ));
                }
            }
        }
    }
    attrs.sort_by(|a, b| (&a.0, &a.1).cmp(&(&b.0, &b.1)));

    let mut declare: Vec<(String, String)> = Vec::new();
    match ctx.mode {
        Mode::Inclusive => {
            for (p, u) in &scope {
                let empty_default_unchanged =
                    p.is_empty() && u.is_empty() && rendered.get("").is_none_or(|r| r.is_empty());
                if !empty_default_unchanged && rendered.get(p) != Some(u) {
                    declare.push((p.clone(), u.clone()));
                }
            }
            if !scope.contains_key("") && rendered.get("").is_some_and(|u| !u.is_empty()) {
                declare.push((String::new(), String::new()));
            }
        }
        Mode::Exclusive => {
            let mut used: Vec<&str> = vec![prefix_of(qname)];
            for a in &attrs {
                let p = prefix_of(&a.2);
                if !p.is_empty() && p != "xml" && !used.contains(&p) {
                    used.push(p);
                }
            }
            for p in used {
                let uri = scope.get(p).cloned().unwrap_or_default();
                let current = rendered.get(p).cloned().unwrap_or_default();
                if p.is_empty() && uri.is_empty() && current.is_empty() {
                    continue;
                }
                if rendered.get(p) != Some(&uri) {
                    declare.push((p.to_string(), uri));
                }
            }
        }
    }
    declare.sort();

    out.push('<');
    out.push_str(qname);
    let mut now_rendered = rendered.clone();
    for (p, u) in &declare {
        if p.is_empty() {
            out.push_str(" xmlns=\"");
        } else {
            out.push_str(" xmlns:");
            out.push_str(p);
            out.push_str("=\"");
        }
        escape_attr(out, u);
        out.push('"');
        now_rendered.insert(p.clone(), u.clone());
    }
    for (_, _, q, v) in &attrs {
        out.push(' ');
        out.push_str(q);
        out.push_str("=\"");
        escape_attr(out, v);
        out.push('"');
    }
    out.push('>');
    for child in node.children() {
        if Some(child.id()) == ctx.exclude {
            continue;
        }
        match child.node_type() {
            NodeType::Element => render_element(ctx, out, child, &now_rendered, false),
            NodeType::Text => escape_text(out, child.text().unwrap_or("")),
            NodeType::PI => render_pi(out, child),
            NodeType::Comment | NodeType::Root => {}
        }
    }
    out.push_str("</");
    out.push_str(qname);
    out.push('>');
}

fn render_pi(out: &mut String, node: Node) {
    if let Some(pi) = node.pi() {
        out.push_str("<?");
        out.push_str(pi.target);
        if let Some(v) = pi.value {
            out.push(' ');
            out.push_str(v);
        }
        out.push_str("?>");
    }
}

/// Canonical form of the subtree rooted at `apex` (an element, or the document root for the
/// whole document), leaving out the subtree `exclude` (e.g. the enveloped signature).
pub fn canonicalize(
    src: &str,
    apex: Node,
    mode: Mode,
    exclude: Option<NodeId>,
) -> Result<String, KsefError> {
    let ctx = Ctx { src, mode, exclude };
    let mut out = String::with_capacity(src.len());
    match apex.node_type() {
        NodeType::Root => {
            let mut after_root = false;
            for child in apex.children() {
                match child.node_type() {
                    NodeType::Element => {
                        render_element(&ctx, &mut out, child, &BTreeMap::new(), true);
                        after_root = true;
                    }
                    NodeType::PI => {
                        if after_root {
                            out.push('\n');
                            render_pi(&mut out, child);
                        } else {
                            render_pi(&mut out, child);
                            out.push('\n');
                        }
                    }
                    _ => {}
                }
            }
        }
        NodeType::Element => {
            // Namespaces "already rendered" above a subset apex: none, so the apex declares
            // everything it needs (inclusive: all in scope; exclusive: those it uses).
            render_element(&ctx, &mut out, apex, &BTreeMap::new(), true);
        }
        _ => return Err(xml_error("canonicalization apex must be an element")),
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn c14n(xml: &str, mode: Mode) -> String {
        let doc = parse(xml).unwrap();
        canonicalize(xml, doc.root(), mode, None).unwrap()
    }

    #[test]
    fn w3c_c14n_example_3_2_start_and_end_tags() {
        // From the C14N 1.0 recommendation, section 3.2 (inclusive).
        let input = r#"<doc>
   <e1   />
   <e2   ></e2>
   <e3   name = "elem3"   id="elem3"   />
   <e4   name="elem4"   id="elem4"   ></e4>
   <e5 a:attr="out" b:attr="sorted" attr2="all" attr="I'm"
      xmlns:b="http://www.ietf.org"
      xmlns:a="http://www.w3.org"
      xmlns="http://example.org"/>
   <e6 xmlns="" xmlns:a="http://www.w3.org">
      <e7 xmlns="http://www.ietf.org">
         <e8 xmlns="" xmlns:a="http://www.w3.org">
            <e9 xmlns="" xmlns:a="http://www.ietf.org"/>
         </e8>
      </e7>
   </e6>
</doc>"#;
        let expected = r#"<doc>
   <e1></e1>
   <e2></e2>
   <e3 id="elem3" name="elem3"></e3>
   <e4 id="elem4" name="elem4"></e4>
   <e5 xmlns="http://example.org" xmlns:a="http://www.w3.org" xmlns:b="http://www.ietf.org" attr="I'm" attr2="all" b:attr="sorted" a:attr="out"></e5>
   <e6 xmlns:a="http://www.w3.org">
      <e7 xmlns="http://www.ietf.org">
         <e8 xmlns="">
            <e9 xmlns:a="http://www.ietf.org"></e9>
         </e8>
      </e7>
   </e6>
</doc>"#;
        assert_eq!(c14n(input, Mode::Inclusive), expected);
    }

    #[test]
    fn w3c_c14n_example_3_4_character_modifications() {
        let input = "<doc>\n   <text>First line&#x0d;&#10;Second line</text>\n   <value>&#x32;</value>\n   <compute><![CDATA[value>\"0\" && value<\"10\" ?\"valid\":\"error\"]]></compute>\n   <compute expr='value>\"0\" &amp;&amp; value&lt;\"10\" ?\"valid\":\"error\"'>valid</compute>\n   <norm attr=' &apos;   &#x20;&#13;&#xa;&#9;   &apos; '/>\n</doc>";
        let expected = "<doc>\n   <text>First line&#xD;\nSecond line</text>\n   <value>2</value>\n   <compute>value&gt;\"0\" &amp;&amp; value&lt;\"10\" ?\"valid\":\"error\"</compute>\n   <compute expr=\"value>&quot;0&quot; &amp;&amp; value&lt;&quot;10&quot; ?&quot;valid&quot;:&quot;error&quot;\">valid</compute>\n   <norm attr=\" '    &#xD;&#xA;&#x9;   ' \"></norm>\n</doc>";
        assert_eq!(c14n(input, Mode::Inclusive), expected);
    }

    #[test]
    fn exclusive_renders_only_visibly_used_namespaces() {
        let xml = r#"<r xmlns="urn:d" xmlns:a="urn:a" xmlns:b="urn:b"><a:x b:y="1"><z/></a:x></r>"#;
        let doc = parse(xml).unwrap();
        let x = doc
            .descendants()
            .find(|n| n.has_tag_name(("urn:a", "x")))
            .unwrap();
        assert_eq!(
            canonicalize(xml, x, Mode::Exclusive, None).unwrap(),
            r#"<a:x xmlns:a="urn:a" xmlns:b="urn:b" b:y="1"><z xmlns="urn:d"></z></a:x>"#
        );
        assert_eq!(
            canonicalize(xml, x, Mode::Inclusive, None).unwrap(),
            r#"<a:x xmlns="urn:d" xmlns:a="urn:a" xmlns:b="urn:b" b:y="1"><z></z></a:x>"#
        );
    }

    #[test]
    fn exclusion_comments_and_declaration() {
        let xml = "<?xml version=\"1.0\"?><!-- c --><r><!-- c --><s>x</s><t/></r>";
        let doc = parse(xml).unwrap();
        let s = doc.descendants().find(|n| n.has_tag_name("s")).unwrap();
        assert_eq!(
            canonicalize(xml, doc.root(), Mode::Exclusive, Some(s.id())).unwrap(),
            "<r><t></t></r>"
        );
    }

    #[test]
    fn dtd_entities_and_huge_documents_are_rejected() {
        let xxe = r#"<?xml version="1.0"?><!DOCTYPE r [<!ENTITY x SYSTEM "file:///etc/passwd">]><r>&x;</r>"#;
        assert!(parse(xxe).is_err());
        let lol =
            r#"<!DOCTYPE r [<!ENTITY a "aaaaaaaaaa"><!ENTITY b "&a;&a;&a;&a;&a;">]><r>&b;</r>"#;
        assert!(parse(lol).is_err());
        let big = format!("<r>{}</r>", "x".repeat(MAX_XML_BYTES));
        assert!(parse(&big).is_err());
        let many = format!("<r>{}</r>", "<a/>".repeat(MAX_NODES as usize));
        assert!(parse(&many).is_err());
        let deep = format!(
            "{}{}",
            "<a>".repeat(MAX_DEPTH + 2),
            "</a>".repeat(MAX_DEPTH + 2)
        );
        assert!(parse(&deep).is_err());
    }
}
