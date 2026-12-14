//! JSON Schema transforms shared by Codex schema generators.

use schemars::Schema;
use schemars::transform::Transform;
use schemars::transform::transform_subschemas;
use serde_json::Map;
use serde_json::Value;
use serde_json::json;
use std::collections::BTreeSet;

/// Keeps generated schemas free of `null` for optional fields, as schemars 0.8's
/// `option_add_null_type = false` did. schemars 1 always adds `null` to `Option<T>`, so this
/// strips it from properties that are not required. A field that must accept `null` should be
/// marked required or use a named `$ref` type, which this leaves alone.
///
/// Insert it before the draft-07 transforms so `$ref` siblings are still rewritten.
#[derive(Clone)]
pub struct OmitNullFromOptionalProperties;

impl Transform for OmitNullFromOptionalProperties {
    fn transform(&mut self, schema: &mut Schema) {
        transform_subschemas(self, schema);
        let required: Vec<String> = schema
            .get("required")
            .and_then(Value::as_array)
            .map(|names| {
                names
                    .iter()
                    .filter_map(Value::as_str)
                    .map(str::to_string)
                    .collect()
            })
            .unwrap_or_default();
        let Some(Value::Object(properties)) = schema.get_mut("properties") else {
            return;
        };
        for (name, property) in properties.iter_mut() {
            if !required.contains(name) {
                strip_null(property);
            }
        }
    }
}

fn strip_null(property: &mut Value) {
    let Value::Object(object) = property else {
        return;
    };
    let mut removed_null = false;
    if let Some(Value::Array(types)) = object.get_mut("type") {
        let before = types.len();
        types.retain(|ty| ty != "null");
        removed_null = types.len() != before;
        if types.len() == 1 {
            let ty = types.remove(0);
            object.insert("type".to_string(), ty);
        }
    }
    if let Some(Value::Array(values)) = object.get_mut("enum")
        && values.contains(&Value::Null)
    {
        values.retain(|value| !value.is_null());
        removed_null = true;
        if values.len() == 1 {
            let value = values.remove(0);
            object.remove("enum");
            object.insert("const".to_string(), value);
        }
    }
    if removed_null {
        return;
    }
    let null_schema = json!({ "type": "null" });
    if let Some(Value::Array(variants)) = object.get("anyOf")
        && variants.len() == 2
        && variants.contains(&null_schema)
        && let Some(Value::Object(inner)) = variants.iter().find(|v| **v != null_schema).cloned()
    {
        object.remove("anyOf");
        for (key, value) in inner {
            object.entry(key).or_insert(value);
        }
    }
}

/// Writes `const` as a single-value `enum`, as schemars 0.8 did for enum tags and unit variants.
///
/// Downstream generators (the Python SDK post-processing in particular) match on the
/// single-value `enum` form.
#[derive(Clone)]
pub struct ConstAsSingleValueEnum;

impl Transform for ConstAsSingleValueEnum {
    fn transform(&mut self, schema: &mut Schema) {
        transform_subschemas(self, schema);
        if let Some(value) = schema.remove("const") {
            schema.insert("enum".to_string(), Value::Array(vec![value]));
        }
    }
}

/// Inlines `allOf: [{"$ref": ...}]` objects that also carry their own `properties`, as
/// schemars 0.8 did for internally tagged newtype variants and flattened fields.
///
/// schemars 1 keeps the referenced struct as a separate definition, which changes the classes
/// that client generators produce. Run this on the root schema after the draft-07 transforms.
/// A definition that is no longer referenced after inlining is removed.
#[derive(Clone)]
pub struct InlineTaggedRefs;

impl Transform for InlineTaggedRefs {
    fn transform(&mut self, schema: &mut Schema) {
        let Some(Value::Object(definitions)) = schema.get("definitions").cloned() else {
            return;
        };
        let Some(root) = schema.as_object_mut() else {
            return;
        };
        let mut inlined = BTreeSet::new();
        for child in root.values_mut() {
            inline_tagged_refs(child, &definitions, &mut inlined);
        }
        if inlined.is_empty() {
            return;
        }
        let mut referenced = BTreeSet::new();
        root.values()
            .for_each(|child| collect_refs(child, &mut referenced));
        if let Some(Value::Object(definitions)) = root.get_mut("definitions") {
            for name in inlined {
                if !referenced.contains(&name) {
                    definitions.remove(&name);
                }
            }
        }
    }
}

fn inline_tagged_refs(
    value: &mut Value,
    definitions: &Map<String, Value>,
    inlined: &mut BTreeSet<String>,
) {
    match value {
        Value::Object(object) => {
            if object.contains_key("properties")
                && let Some(name) = single_all_of_ref(object)
                && let Some(Value::Object(target)) = definitions.get(&name)
            {
                // The target may itself use the same shape.
                let mut target_value = Value::Object(target.clone());
                inline_tagged_refs(&mut target_value, definitions, inlined);
                if let Value::Object(target) = target_value {
                    object.remove("allOf");
                    merge_object_schema(object, target);
                    inlined.insert(name);
                }
            }
            for child in object.values_mut() {
                inline_tagged_refs(child, definitions, inlined);
            }
        }
        Value::Array(items) => {
            for item in items {
                inline_tagged_refs(item, definitions, inlined);
            }
        }
        _ => {}
    }
}

fn single_all_of_ref(object: &Map<String, Value>) -> Option<String> {
    let Value::Array(all_of) = object.get("allOf")? else {
        return None;
    };
    let [Value::Object(only)] = all_of.as_slice() else {
        return None;
    };
    if only.len() != 1 {
        return None;
    }
    only.get("$ref")?
        .as_str()?
        .strip_prefix("#/definitions/")
        .map(str::to_string)
}

fn merge_object_schema(object: &mut Map<String, Value>, target: Map<String, Value>) {
    for (key, value) in target {
        match (key.as_str(), object.get_mut(&key), value) {
            ("properties", Some(Value::Object(own)), Value::Object(theirs)) => {
                for (name, property) in theirs {
                    own.entry(name).or_insert(property);
                }
            }
            ("required", Some(Value::Array(own)), Value::Array(theirs)) => {
                for name in theirs {
                    if !own.contains(&name) {
                        own.push(name);
                    }
                }
            }
            (_, Some(_), _) => {}
            (_, None, value) => {
                object.insert(key, value);
            }
        }
    }
}

fn collect_refs(value: &Value, referenced: &mut BTreeSet<String>) {
    match value {
        Value::Object(object) => {
            if let Some(name) = object
                .get("$ref")
                .and_then(Value::as_str)
                .and_then(|reference| reference.strip_prefix("#/definitions/"))
            {
                referenced.insert(name.to_string());
            }
            object
                .values()
                .for_each(|child| collect_refs(child, referenced));
        }
        Value::Array(items) => items.iter().for_each(|item| collect_refs(item, referenced)),
        _ => {}
    }
}
