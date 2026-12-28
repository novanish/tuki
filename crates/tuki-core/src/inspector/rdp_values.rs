use super::backend::{ObjectProperties, Property, RemoteValue, Scope};
use serde_json::{Map, Value as Json, json};

pub(super) fn grip(value: RemoteValue) -> Json {
    match value {
        RemoteValue::Uninitialized => json!({"type":"uninitialized"}),
        RemoteValue::Undefined => json!({"type":"undefined"}),
        RemoteValue::Null => json!({"type":"null"}),
        RemoteValue::Boolean(value) => json!(value),
        RemoteValue::String(value) => json!(value),
        RemoteValue::BigInt(text) => json!({"type":"BigInt","text":text}),
        RemoteValue::Symbol(name) => json!({"type":"symbol","name":name}),
        RemoteValue::Object {
            handle,
            class,
            preview,
        } => {
            let class = match class {
                "EcmascriptFunctionObject" | "NativeFunction" => "Function",
                "GlobalObject" => "global",
                "ProxyObject" => "Proxy",
                class => class,
            };
            let mut result = json!({"type":"object","actor":handle,"class":class});
            if let Some(preview) = preview {
                if preview.map {
                    let entries: Vec<_> = preview
                        .entries
                        .into_iter()
                        .map(|(key, value)| json!([key.map(grip), grip(value)]))
                        .collect();
                    result["preview"] =
                        json!({"kind":"MapLike","size":preview.size,"entries":entries});
                } else {
                    let items: Vec<_> = preview
                        .entries
                        .into_iter()
                        .map(|(_, value)| grip(value))
                        .collect();
                    result["preview"] =
                        json!({"kind":"ArrayLike","length":preview.size,"items":items});
                }
            }
            result
        }
        RemoteValue::Number(number) => {
            if number.is_nan() {
                json!({"type":"NaN"})
            } else if number == f64::INFINITY {
                json!({"type":"Infinity"})
            } else if number == f64::NEG_INFINITY {
                json!({"type":"-Infinity"})
            } else if number == 0.0 && number.is_sign_negative() {
                json!({"type":"-0"})
            } else {
                json!(number)
            }
        }
    }
}

fn property(property: Property) -> Json {
    let mut result = json!({"enumerable":property.enumerable,"configurable":property.configurable});
    if let Some(value) = property.value {
        result["value"] = grip(value);
        result["writable"] = json!(property.writable);
    }
    if let Some(getter) = property.getter {
        result["get"] = grip(getter);
    }
    if let Some(setter) = property.setter {
        result["set"] = grip(setter);
    }
    result
}

pub(super) fn properties(inspection: ObjectProperties) -> Json {
    let mut own = Map::new();
    let mut symbols = Vec::new();
    for entry in inspection.properties {
        let name = entry.name.clone();
        if entry.symbol {
            symbols.push(json!({"name":name,"descriptor":property(entry)}));
        } else {
            own.insert(name, property(entry));
        }
    }
    json!({"ownProperties":own,"ownSymbols":symbols,"prototype":grip(inspection.prototype),"safeGetterValues":{}})
}

pub(super) fn scope(scope: Scope) -> Json {
    match scope {
        Scope::Object(object) => json!({"type":"object","object":grip(object)}),
        Scope::Declarative {
            function_name,
            bindings,
        } => {
            let variables: Map<_, _> = bindings
                .into_iter()
                .map(|binding| {
                    (
                        binding.name,
                        json!({"value":grip(binding.value),"writable":binding.mutable,
                    "enumerable":true,"configurable":false}),
                    )
                })
                .collect();
            let mut result = json!({"type":if function_name.is_some() { "function" } else { "block" },
                "bindings":{"arguments":[],"variables":variables}});
            if let Some(name) = function_name {
                result["function"] = json!({"displayName":name});
            }
            result
        }
    }
}
