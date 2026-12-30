use serde::de::{self, Deserialize, Deserializer, MapAccess, SeqAccess, Visitor};
use serde_json::{Map, Value};
use std::fmt;

struct Checked(Value);

impl<'de> Deserialize<'de> for Checked {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        struct Check;
        impl<'de> Visitor<'de> for Check {
            type Value = Checked;
            fn expecting(&self, f: &mut fmt::Formatter) -> fmt::Result {
                f.write_str("JSON with unique keys")
            }
            fn visit_map<A: MapAccess<'de>>(self, mut a: A) -> Result<Checked, A::Error> {
                let mut map = Map::new();
                while let Some(k) = a.next_key::<String>()? {
                    if k.contains('\0') || map.contains_key(&k) {
                        return Err(de::Error::custom("invalid or duplicate key"));
                    }
                    map.insert(k, a.next_value::<Checked>()?.0);
                }
                Ok(Checked(Value::Object(map)))
            }
            fn visit_seq<A: SeqAccess<'de>>(self, mut a: A) -> Result<Checked, A::Error> {
                let mut items = Vec::new();
                while let Some(item) = a.next_element::<Checked>()? {
                    items.push(item.0);
                }
                Ok(Checked(Value::Array(items)))
            }
            fn visit_str<E: de::Error>(self, s: &str) -> Result<Checked, E> {
                if s.contains('\0') {
                    return Err(E::custom("NUL in string"));
                }
                Ok(Checked(s.into()))
            }
            fn visit_bool<E: de::Error>(self, b: bool) -> Result<Checked, E> {
                Ok(Checked(b.into()))
            }
            fn visit_i64<E: de::Error>(self, n: i64) -> Result<Checked, E> {
                Ok(Checked(n.into()))
            }
            fn visit_u64<E: de::Error>(self, n: u64) -> Result<Checked, E> {
                Ok(Checked(n.into()))
            }
            fn visit_f64<E: de::Error>(self, n: f64) -> Result<Checked, E> {
                if !n.is_finite() {
                    return Err(E::custom("non-finite value"));
                }
                Ok(Checked(n.into()))
            }
            fn visit_unit<E: de::Error>(self) -> Result<Checked, E> {
                Ok(Checked(Value::Null))
            }
        }
        d.deserialize_any(Check)
    }
}

pub fn checked(s: &str) -> Result<Value, String> {
    serde_json::from_str::<Checked>(s)
        .map(|v| v.0)
        .map_err(|e| e.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn reject_shadowed_values() {
        assert!(checked(r#"{"leases":{"p":true,"p":false}}"#).is_err());
        assert!(checked(r#"{"x":1e999}"#).is_err());
        assert!(checked(r#"{"x":1,"y":[null,"a"]}"#).is_ok());
    }
}
