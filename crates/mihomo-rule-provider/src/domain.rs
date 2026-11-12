use std::mem::size_of;

use crate::{BinaryReader, Error, Limits, Result};

/// The on-wire breadth-first LOUDS tree, with one small rank index per word.
/// Keeping the stored '+' edges preserves the difference between `.example`
/// and `+.example`; exporting either one as text loses that distinction.
pub(crate) struct DomainSet {
    leaves: Vec<u64>,
    bitmap: Vec<u64>,
    labels: Vec<u8>,
    ranks: Vec<u32>,
}

impl std::fmt::Debug for DomainSet {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("DomainSet")
            .field("nodes", &self.labels.len().saturating_add(1))
            .field("memory_bytes", &self.memory_bytes())
            .finish_non_exhaustive()
    }
}

#[derive(Clone, Copy)]
struct Span {
    start: u32,
    end: u32,
}

impl DomainSet {
    pub(crate) fn from_patterns(patterns: &[String], limits: &Limits) -> Result<Self> {
        if patterns.len() > limits.rules {
            return Err(Error::Limit("domain rules"));
        }
        let mut set = Self {
            leaves: Vec::new(),
            bitmap: Vec::new(),
            labels: Vec::new(),
            ranks: Vec::new(),
        };
        if patterns.is_empty() {
            return Ok(set);
        }
        // Flat key storage and two breadth-first frontiers avoid a map or an
        // allocation for every character. Builder capacities share one budget
        // with the result, including the temporary normalized keys.
        {
            let mut used = 0;
            let mut arena = Vec::new();
            let mut keys = Vec::new();
            for pattern in patterns {
                validate_pattern(pattern)?;
                if let Some(suffix) = pattern.strip_prefix("+.") {
                    add_key(suffix, false, &mut arena, &mut keys, &mut used, limits)?;
                    add_key(suffix, true, &mut arena, &mut keys, &mut used, limits)?;
                } else if let Some(suffix) = pattern.strip_prefix('.') {
                    add_key(suffix, true, &mut arena, &mut keys, &mut used, limits)?;
                } else {
                    add_key(pattern, false, &mut arena, &mut keys, &mut used, limits)?;
                }
            }
            keys.sort_unstable_by(|left, right| key(&arena, *left).cmp(key(&arena, *right)));
            keys.dedup_by(|left, right| key(&arena, *left) == key(&arena, *right));
            let mut current = Vec::new();
            let mut next = Vec::new();
            push(
                &mut current,
                Span {
                    start: 0,
                    end: index(keys.len())?,
                },
                &mut used,
                limits,
            )?;
            let mut depth = 0;
            let mut node = 0;
            let mut bit = 0;
            while !current.is_empty() {
                next.clear();
                for range in &current {
                    let mut start = range.start as usize;
                    let end = range.end as usize;
                    let terminal = key(&arena, keys[start]).len() == depth;
                    append_bit(&mut set.leaves, node, terminal, &mut used, limits)?;
                    if terminal {
                        start += 1;
                    }
                    while start < end {
                        let label = key(&arena, keys[start])[depth];
                        let mut stop = start + 1;
                        while stop < end && key(&arena, keys[stop])[depth] == label {
                            stop += 1;
                        }
                        push(&mut set.labels, label, &mut used, limits)?;
                        append_bit(&mut set.bitmap, bit, false, &mut used, limits)?;
                        bit += 1;
                        push(
                            &mut next,
                            Span {
                                start: index(start)?,
                                end: index(stop)?,
                            },
                            &mut used,
                            limits,
                        )?;
                        start = stop;
                    }
                    append_bit(&mut set.bitmap, bit, true, &mut used, limits)?;
                    bit += 1;
                    node += 1;
                }
                std::mem::swap(&mut current, &mut next);
                depth += 1;
            }
        }
        set.build_ranks(limits)?;
        Ok(set)
    }

    pub(crate) fn from_mrs(reader: &mut BinaryReader<'_>, limits: &Limits) -> Result<Self> {
        if reader.byte()? != 1 {
            return Err(Error::Invalid("domain MRS version"));
        }
        let leaves = words(reader)?;
        let bitmap = words(reader)?;
        let labels_len = reader.len()?;
        let labels = reader.bytes(labels_len)?;
        let view = View {
            leaves,
            bitmap,
            labels,
        };
        view.validate(limits)?;
        // No allocation is made from declared lengths until the borrowed
        // representation has passed both graph and memory validation.
        let mut set = Self {
            leaves: copy_words(leaves)?,
            bitmap: copy_words(bitmap)?,
            labels: Vec::new(),
            ranks: Vec::new(),
        };
        set.labels
            .try_reserve_exact(labels.len())
            .map_err(|_| Error::Limit("domain memory"))?;
        set.labels.extend_from_slice(labels);
        set.build_ranks(limits)?;
        Ok(set)
    }

    pub(crate) fn memory_bytes(&self) -> usize {
        self.leaves.capacity() * size_of::<u64>()
            + self.bitmap.capacity() * size_of::<u64>()
            + self.labels.capacity()
            + self.ranks.capacity() * size_of::<u32>()
    }

    fn build_ranks(&mut self, limits: &Limits) -> Result<()> {
        let mut used = self.memory_bytes();
        push(&mut self.ranks, 0, &mut used, limits)?;
        let mut rank = 0_u32;
        for word in &self.bitmap {
            rank = rank
                .checked_add(word.count_ones())
                .ok_or(Error::Limit("domain nodes"))?;
            push(&mut self.ranks, rank, &mut used, limits)?;
        }
        Ok(())
    }

    fn leaf(&self, node: usize) -> bool {
        self.leaves[node / 64] & (1_u64 << (node % 64)) != 0
    }

    fn rank(&self, position: usize) -> usize {
        let offset = position % 64;
        self.ranks[position / 64] as usize
            + (self.bitmap[position / 64] & ((1_u64 << offset) - 1)).count_ones() as usize
    }

    fn select(&self, one: bool, nth: usize) -> usize {
        let prefix = |word: usize| {
            if one {
                self.ranks[word] as usize
            } else {
                word * 64 - self.ranks[word] as usize
            }
        };
        let mut low = 0;
        let mut high = self.bitmap.len();
        while low < high {
            let middle = low + (high - low) / 2;
            if prefix(middle + 1) > nth {
                high = middle;
            } else {
                low = middle + 1;
            }
        }
        let mut word = if one {
            self.bitmap[low]
        } else {
            !self.bitmap[low]
        };
        for _ in prefix(low)..nth {
            word &= word - 1;
        }
        low * 64 + word.trailing_zeros() as usize
    }

    fn children(&self, node: usize) -> std::ops::Range<usize> {
        let start = if node == 0 {
            0
        } else {
            self.select(true, node - 1) + 1
        };
        start - node..self.select(true, node) - node
    }

    /// Stackless depth-first matching. The tree gives us the parent of any
    /// edge, so wildcard alternatives require neither recursion nor a heap
    /// stack, even for patterns with hundreds of labels.
    pub(crate) fn contains(&self, name: &str) -> bool {
        if self.labels.is_empty() {
            return false;
        }
        let key = Key::new(name);
        let mut node = 0;
        let mut position = 0;
        let mut edge = 0;
        loop {
            if position == key.len {
                if self.leaf(node) {
                    return true;
                }
            } else {
                let end = self.children(node).end;
                let mut descended = false;
                while edge < end {
                    let label = self.labels[edge];
                    if label == b'+' {
                        return true;
                    }
                    if label == b'*' || label == key.at(position) {
                        if label == b'*' {
                            while position < key.len && key.at(position) != b'.' {
                                position += 1;
                            }
                        } else {
                            position += 1;
                        }
                        node = edge + 1;
                        edge = self.children(node).start;
                        descended = true;
                        break;
                    }
                    edge += 1;
                }
                if descended {
                    continue;
                }
            }
            if node == 0 {
                return false;
            }
            let previous_edge = node - 1;
            if self.labels[previous_edge] == b'*' {
                while position > 0 && key.at(position - 1) != b'.' {
                    position -= 1;
                }
            } else {
                position -= 1;
            }
            node = self.rank(self.select(false, previous_edge));
            edge = previous_edge + 1;
        }
    }

    #[cfg(test)]
    pub(crate) fn test_binary(&self) -> Vec<u8> {
        let mut output = vec![1];
        for words in [&self.leaves, &self.bitmap] {
            output.extend_from_slice(&(words.len() as i64).to_be_bytes());
            for word in words {
                output.extend_from_slice(&word.to_be_bytes());
            }
        }
        output.extend_from_slice(&(self.labels.len() as i64).to_be_bytes());
        output.extend_from_slice(&self.labels);
        output
    }
}

fn validate_pattern(pattern: &str) -> Result<()> {
    if pattern.is_empty()
        || pattern.ends_with('.')
        || pattern.contains('/')
        || pattern.chars().next().is_some_and(char::is_whitespace)
        || pattern.chars().next_back().is_some_and(char::is_whitespace)
    {
        return Err(Error::Invalid("domain pattern"));
    }
    let mut parts = pattern.split('.').enumerate().peekable();
    while let Some((index, part)) = parts.next() {
        if (part.is_empty() && index != 0)
            || (part.contains('+') && (part != "+" || index != 0 || parts.peek().is_none()))
            || (part.contains('*') && part != "*")
        {
            return Err(Error::Invalid("domain pattern"));
        }
    }
    Ok(())
}

fn lower(character: char) -> char {
    // Go unicode.ToLower maps one rune; Rust's str::to_lowercase also performs
    // expansion and contextual sigma handling, which changes matching.
    character.to_lowercase().next().unwrap_or(character)
}

fn add_key(
    value: &str,
    recursive: bool,
    arena: &mut Vec<u8>,
    keys: &mut Vec<Span>,
    used: &mut usize,
    limits: &Limits,
) -> Result<()> {
    let start = index(arena.len())?;
    for character in value.chars().rev().map(lower) {
        let mut buffer = [0; 4];
        for byte in character.encode_utf8(&mut buffer).bytes() {
            push(arena, byte, used, limits)?;
        }
    }
    if recursive {
        push(arena, b'.', used, limits)?;
        push(arena, b'+', used, limits)?;
    }
    push(
        keys,
        Span {
            start,
            end: index(arena.len())?,
        },
        used,
        limits,
    )
}

fn index(value: usize) -> Result<u32> {
    u32::try_from(value).map_err(|_| Error::Limit("domain nodes"))
}

fn key(arena: &[u8], range: Span) -> &[u8] {
    &arena[range.start as usize..range.end as usize]
}

fn push<T>(values: &mut Vec<T>, value: T, used: &mut usize, limits: &Limits) -> Result<()> {
    if values.len() == values.capacity() {
        let available = limits.compiled_bytes.saturating_sub(*used) / size_of::<T>();
        let growth = values.capacity().max(1).min(available);
        if growth == 0 {
            return Err(Error::Limit("domain memory"));
        }
        let old = values.capacity();
        values
            .try_reserve_exact(growth)
            .map_err(|_| Error::Limit("domain memory"))?;
        *used += (values.capacity() - old) * size_of::<T>();
        if *used > limits.compiled_bytes {
            return Err(Error::Limit("domain memory"));
        }
    }
    values.push(value);
    Ok(())
}

fn append_bit(
    words: &mut Vec<u64>,
    position: usize,
    value: bool,
    used: &mut usize,
    limits: &Limits,
) -> Result<()> {
    if position / 64 == words.len() {
        push(words, 0, used, limits)?;
    }
    if value {
        words[position / 64] |= 1_u64 << (position % 64);
    }
    Ok(())
}

fn words<'a>(reader: &mut BinaryReader<'a>) -> Result<&'a [u8]> {
    let count = reader.len()?;
    let bytes = count.checked_mul(8).ok_or(Error::Limit("domain memory"))?;
    reader.bytes(bytes)
}

fn copy_words(bytes: &[u8]) -> Result<Vec<u64>> {
    let mut result = Vec::new();
    result
        .try_reserve_exact(bytes.len() / 8)
        .map_err(|_| Error::Limit("domain memory"))?;
    for chunk in bytes.as_chunks::<8>().0 {
        result.push(u64::from_be_bytes(*chunk));
    }
    Ok(result)
}

struct View<'a> {
    leaves: &'a [u8],
    bitmap: &'a [u8],
    labels: &'a [u8],
}

impl View<'_> {
    fn word(bytes: &[u8], word: usize) -> u64 {
        u64::from_be_bytes(
            bytes[word * 8..word * 8 + 8]
                .try_into()
                .expect("validated word"),
        )
    }

    fn bit(bytes: &[u8], position: usize) -> bool {
        Self::word(bytes, position / 64) & (1_u64 << (position % 64)) != 0
    }

    fn padding(bytes: &[u8], bits: usize) -> bool {
        let remainder = bits % 64;
        remainder == 0 || Self::word(bytes, bits / 64) >> remainder == 0
    }

    fn validate(&self, limits: &Limits) -> Result<()> {
        let invalid = || Error::Invalid("domain MRS tree");
        let edges = self.labels.len();
        let nodes = edges.checked_add(1).ok_or_else(invalid)?;
        let bits = edges
            .checked_mul(2)
            .and_then(|value| value.checked_add(1))
            .ok_or_else(invalid)?;
        if edges == 0
            || nodes > u32::MAX as usize
            || self.leaves.len() != nodes.div_ceil(64) * 8
            || self.bitmap.len() != bits.div_ceil(64) * 8
            || !Self::padding(self.leaves, nodes)
            || !Self::padding(self.bitmap, bits)
            || Self::bit(self.leaves, 0)
        {
            return Err(invalid());
        }
        let memory = self
            .leaves
            .len()
            .checked_add(self.bitmap.len())
            .and_then(|value| value.checked_add(edges))
            .and_then(|value| value.checked_add((self.bitmap.len() / 8 + 1) * 4))
            .ok_or(Error::Limit("domain memory"))?;
        if memory > limits.compiled_bytes {
            return Err(Error::Limit("domain memory"));
        }
        let mut position = 0;
        let mut created = 1;
        let mut edge = 0;
        for node in 0..nodes {
            if node >= created {
                return Err(invalid());
            }
            let mut previous = None;
            let mut children = 0;
            while position < bits && !Self::bit(self.bitmap, position) {
                let label = *self.labels.get(edge).ok_or_else(invalid)?;
                if previous.is_some_and(|last| last >= label)
                    || label == b'/'
                    || (matches!(label, b'*' | b'+') && node != 0 && self.labels[node - 1] != b'.')
                    || (label == b'+' && node == 0)
                    || (node != 0 && self.labels[node - 1] == b'*' && label != b'.')
                {
                    return Err(invalid());
                }
                previous = Some(label);
                edge += 1;
                children += 1;
                created += 1;
                position += 1;
            }
            if position == bits
                || (children == 0 && !Self::bit(self.leaves, node))
                || (node != 0
                    && self.labels[node - 1] == b'+'
                    && (children != 0 || !Self::bit(self.leaves, node)))
            {
                return Err(invalid());
            }
            position += 1;
        }
        if position != bits || edge != edges {
            return Err(invalid());
        }
        Ok(())
    }
}

struct Key<'a> {
    name: &'a str,
    len: usize,
    ascii: bool,
}

impl<'a> Key<'a> {
    fn new(name: &'a str) -> Self {
        let ascii = name.is_ascii();
        let len = if ascii {
            name.len()
        } else {
            name.chars().map(lower).map(char::len_utf8).sum()
        };
        Self { name, len, ascii }
    }

    fn at(&self, mut position: usize) -> u8 {
        if self.ascii {
            return self.name.as_bytes()[self.name.len() - 1 - position].to_ascii_lowercase();
        }
        for character in self.name.chars().rev().map(lower) {
            let mut buffer = [0; 4];
            let bytes = character.encode_utf8(&mut buffer).as_bytes();
            if position < bytes.len() {
                return bytes[position];
            }
            position -= bytes.len();
        }
        unreachable!("position is within the normalized key")
    }
}
