//! The policy's path patterns, matched by name. `*` is any run of characters within one name and `?` one
//! character of a name; a `**` name is any run of names, none included. Every other character matches itself.

/// Whether `text` holds a wildcard.
pub(crate) fn is_glob(text: &str) -> bool {
    text.contains(['*', '?'])
}

/// Whether an entry of `specs` covers the absolute `path` as its mount would: it matches the path or a folder that
/// holds it. An entry is absolute or starts with `**/`.
pub(crate) fn covers(specs: &[String], path: &str) -> bool {
    let names: Vec<&str> = path.split('/').filter(|name| !name.is_empty()).collect();
    specs.iter().any(|spec| {
        let (rest, anywhere) = match spec.strip_prefix("**/") {
            Some(rest) => (rest, true),
            None => (spec.as_str(), false),
        };
        let pattern: Vec<Name> = rest
            .strip_suffix("/**")
            .unwrap_or(rest)
            .split('/')
            .filter(|name| !name.is_empty())
            .map(Name::of)
            .collect();
        (0..=names.len()).any(|end| {
            let starts = if anywhere { end } else { 0 };
            (0..=starts).any(|start| whole(&pattern, &names[start..end]))
        })
    })
}

/// A `**/` pattern, as the names the walk compares with a path relative to the folder it walks.
#[cfg(any(target_os = "linux", test))]
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Walked {
    names: Vec<Name>,
}

/// One name of a walked pattern, sorted once so the walk compares a literal name without the glob matcher.
#[derive(Clone, Debug, PartialEq, Eq)]
enum Name {
    /// `**`: any run of names, none included.
    Any,
    /// A name with no wildcard, which matches only itself.
    Literal(String),
    /// A name with a `*` or a `?`.
    Glob(String),
}

impl Name {
    fn of(name: &str) -> Name {
        match name {
            "**" => Name::Any,
            _ if is_glob(name) => Name::Glob(name.to_string()),
            _ => Name::Literal(name.to_string()),
        }
    }

    /// Whether one name of a path matches this one; `**` matches any.
    fn matches(&self, name: &str) -> bool {
        match self {
            Name::Any => true,
            Name::Literal(literal) => literal == name,
            Name::Glob(glob) => name_matches(glob, name),
        }
    }
}

#[cfg(any(target_os = "linux", test))]
impl Walked {
    /// The pattern `spec` is, when it starts with `**/`. A trailing `/**` goes: the folder it names is mounted
    /// whole, which covers everything under it.
    pub(crate) fn of(spec: &str) -> Option<Walked> {
        let rest = spec.strip_prefix("**/")?;
        let rest = rest.strip_suffix("/**").unwrap_or(rest);
        Some(Walked {
            names: rest.split('/').map(Name::of).collect(),
        })
    }

    /// Whether the pattern can match a path whose last name is `name`: the walk asks it of every entry first.
    pub(crate) fn may_end(&self, name: &str) -> bool {
        self.names.last().is_some_and(|last| last.matches(name))
    }

    /// Whether the path `rel`, relative to the walked folder, matches: the pattern's names match its last names.
    pub(crate) fn matches<S: AsRef<str>>(&self, rel: &[S]) -> bool {
        match self.names.as_slice() {
            // One name but `**`, such as `**/.git`: only the path's last name can match it.
            [only] if *only != Name::Any => {
                rel.last().is_some_and(|last| only.matches(last.as_ref()))
            }
            names => (0..rel.len()).any(|start| whole(names, &rel[start..])),
        }
    }
}

/// Whether `names` match all of `path`.
fn whole<S: AsRef<str>>(names: &[Name], path: &[S]) -> bool {
    match names.split_first() {
        None => path.is_empty(),
        Some((Name::Any, rest)) => (0..=path.len()).any(|skip| whole(rest, &path[skip..])),
        Some((first, rest)) => path
            .split_first()
            .is_some_and(|(name, tail)| first.matches(name.as_ref()) && whole(rest, tail)),
    }
}

/// Whether one name matches one name's glob. ASCII on both sides compares bytes in place; anything else compares
/// characters, so `?` takes one character however many bytes it is.
pub(crate) fn name_matches(glob: &str, name: &str) -> bool {
    if glob.is_ascii() && name.is_ascii() {
        return units_match(glob.as_bytes(), name.as_bytes(), b'*', b'?');
    }
    let (glob, name): (Vec<char>, Vec<char>) = (glob.chars().collect(), name.chars().collect());
    units_match(&glob, &name, '*', '?')
}

/// The glob match over one name's bytes or characters: `star` is any run of units, `one` any one unit.
fn units_match<T: Copy + PartialEq>(glob: &[T], name: &[T], star_unit: T, one: T) -> bool {
    let (mut g, mut n) = (0, 0);
    // The last `*` seen, and where in `name` it started to match: on a mismatch it takes one more character.
    let mut star: Option<(usize, usize)> = None;
    while n < name.len() {
        match glob.get(g) {
            Some(&c) if c == star_unit => {
                star = Some((g, n));
                g += 1;
            }
            Some(&c) if c == one || c == name[n] => {
                g += 1;
                n += 1;
            }
            _ => match star {
                Some((at, from)) => {
                    g = at + 1;
                    n = from + 1;
                    star = Some((at, from + 1));
                }
                None => return false,
            },
        }
    }
    glob[g..].iter().all(|&c| c == star_unit)
}
