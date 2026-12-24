//! Compiled indexes return positions in declaration order. Keeping the routes
//! themselves in vectors also lets health checks visit each upstream just once.

use std::borrow::Cow;
use std::collections::HashMap;
use std::collections::hash_map::Entry;
use std::hash::{Hash, Hasher};

use super::GatewayDomainPattern;

/// A table owns its keys, but lookups borrow the original host or label.
/// Fold bounded chunks while hashing so even unusually long names never need
/// a heap buffer, truncation or a different lookup algorithm.
#[derive(Debug, Eq)]
struct Domain<'a>(Cow<'a, str>);

impl PartialEq for Domain<'_> {
    fn eq(&self, other: &Self) -> bool {
        self.0.eq_ignore_ascii_case(&other.0)
    }
}

impl Hash for Domain<'_> {
    fn hash<H: Hasher>(&self, state: &mut H) {
        let mut buf = [0; 64];
        for chunk in self.0.as_bytes().chunks(buf.len()) {
            let folded = &mut buf[..chunk.len()];
            folded.copy_from_slice(chunk);
            folded.make_ascii_lowercase();
            state.write(folded);
        }
        state.write_u8(0xff);
    }
}

#[derive(Debug, Default)]
pub(super) struct DomainIndex<T> {
    exact: HashMap<Domain<'static>, T>,
    // A reverse label trie, stored flat so very deep names never recurse.
    suffixes: Vec<SuffixNode<T>>,
}

#[derive(Debug, Default)]
struct SuffixNode<T> {
    children: HashMap<Domain<'static>, usize>,
    value: Option<T>,
}

impl<T: Default> DomainIndex<T> {
    pub(super) fn entry(
        &mut self,
        pattern: GatewayDomainPattern<'_>,
        init: impl FnOnce() -> T,
    ) -> &mut T {
        let suffix = match pattern {
            GatewayDomainPattern::Exact(host) => {
                return self
                    .exact
                    .entry(Domain(Cow::Owned(host.into_owned())))
                    .or_insert_with(init);
            }
            GatewayDomainPattern::Wildcard(suffix) => suffix,
        };
        if self.suffixes.is_empty() {
            self.suffixes.push(SuffixNode::default());
        }
        let mut node = 0;
        for label in suffix.rsplit('.') {
            node = match self.suffixes[node].children.get(&Domain(Cow::Borrowed(label))) {
                Some(&child) => child,
                None => {
                    let child = self.suffixes.len();
                    self.suffixes.push(SuffixNode::default());
                    self.suffixes[node]
                        .children
                        .insert(Domain(Cow::Owned(label.to_owned())), child);
                    child
                }
            };
        }
        self.suffixes[node].value.get_or_insert_with(init)
    }

    /// An exact legacy domain can miss on path. Only then consider wildcard
    /// candidates, in declaration order rather than suffix length order.
    pub(super) fn find(&self, host: &str, select: impl Fn(&T) -> Option<usize>) -> Option<usize> {
        if let Some(index) = self.exact.get(&Domain(Cow::Borrowed(host))).and_then(&select) {
            return Some(index);
        }
        let mut node = self.suffixes.first()?;
        let mut best: Option<usize> = None;
        let mut rest = host;
        while let Some((prefix, label)) = rest.rsplit_once('.') {
            if prefix.is_empty() || node.children.is_empty() {
                break;
            }
            let Some(&child) = node.children.get(&Domain(Cow::Borrowed(label))) else { break };
            node = &self.suffixes[child];
            if let Some(index) = node.value.as_ref().and_then(&select) {
                best = Some(best.map_or(index, |earlier| earlier.min(index)));
            }
            rest = prefix;
        }
        best
    }
}

#[derive(Debug, Default)]
pub(super) struct PathIndex {
    prefixes: HashMap<String, usize>,
    longest: usize,
}

impl PathIndex {
    /// First declaration wins for legacy routes. Host groups reject duplicates.
    pub(super) fn insert(&mut self, prefix: &str, index: usize) -> bool {
        // The root group matches at the boundary before the first slash.
        let prefix = if prefix == "/" { "" } else { prefix };
        let Entry::Vacant(entry) = self.prefixes.entry(prefix.to_owned()) else {
            return false;
        };
        entry.insert(index);
        self.longest = self.longest.max(prefix.len());
        true
    }

    /// Try only segment boundaries, longest first. Limit the scan to the
    /// configured prefixes even for requests with very long path tails.
    pub(super) fn matches<'a>(&'a self, path: &'a str) -> impl Iterator<Item = usize> + 'a {
        let end = path.floor_char_boundary(self.longest + 1);
        let exact = (!path.is_empty() && path.len() <= self.longest).then_some(path);
        let parents = path[..end].rmatch_indices('/').map(move |(pos, _)| &path[..pos]);
        exact.into_iter().chain(parents).filter_map(|prefix| self.prefixes.get(prefix).copied())
    }
}
