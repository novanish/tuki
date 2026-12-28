use std::collections::{BTreeMap, HashMap};

use super::{Inspector, Request, Response, Session, json};
use crate::values::Ctx;

const HOST: &str = "tuki-debugger://runtime/1";
const TYPES: [(&str, &str); 2] = [
    ("local-storage", "localStorage"),
    ("session-storage", "sessionStorage"),
];

#[derive(Default)]
pub(super) struct Stores(HashMap<String, BTreeMap<String, String>>);

impl Stores {
    pub fn contains(&self, actor: &str) -> bool {
        self.0.contains_key(actor)
    }

    pub fn unwatch(&mut self, resource: &str) {
        for (name, actor) in TYPES {
            if name == resource {
                self.0.remove(actor);
            }
        }
    }
}

fn entries(ctx: Ctx<'_>, kind: &str) -> Result<BTreeMap<String, String>, String> {
    let result = super::super::storage::call(ctx, kind, "entries", "", "")?;
    let pairs = result
        .as_array()
        .ok_or("Storage provider must return an array")?;
    let mut entries = BTreeMap::new();
    let mut bytes = 0;
    for pair in pairs {
        let name = pair[0].as_str().ok_or("Storage key must be a string")?;
        let value = pair[1].as_str().ok_or("Storage value must be a string")?;
        bytes += name.len() + value.len();
        if bytes > 32 * 1024 * 1024 || entries.len() >= 100_000 {
            return Err("Storage inspection exceeds 32 MiB or 100,000 entries".into());
        }
        if entries.insert(name.to_owned(), value.to_owned()).is_some() {
            return Err("Storage provider returned a duplicate key".into());
        }
    }
    Ok(entries)
}

impl Session {
    pub(super) fn check_storage(&self, ctx: Ctx<'_>, resource: &str) -> Result<(), String> {
        let Some((_, actor)) = TYPES.iter().find(|(name, _)| *name == resource) else {
            return Ok(());
        };
        let available = super::super::storage::call(ctx, "", "list", "", "")?;
        if available
            .as_array()
            .is_some_and(|list| list.iter().any(|kind| kind == actor))
        {
            entries(ctx, actor)?;
        }
        Ok(())
    }

    pub fn flush_storage(&mut self, _inspector: &Inspector, ctx: Ctx<'_>) {
        if !self.target_watched || !TYPES.iter().any(|(kind, _)| self.resources.contains(*kind)) {
            return;
        }
        let result = self.update_storage(ctx);
        if let Err(message) = result {
            self.storage.0.clear();
            self.error("watcher", "storageError", &message);
            self.peer.close();
        }
    }

    fn update_storage(&mut self, ctx: Ctx<'_>) -> Result<(), String> {
        let available = super::super::storage::call(ctx, "", "list", "", "")?;
        let available = available
            .as_array()
            .ok_or("Invalid storage provider list")?;
        for (resource, actor) in TYPES {
            if !self.resources.contains(resource) || !available.iter().any(|kind| kind == actor) {
                continue;
            }
            let current = entries(ctx, actor)?;
            if let Some(previous) = self.storage.0.get(actor) {
                if previous == &current {
                    continue;
                }
                if current.is_empty() {
                    self.send(
                        actor,
                        json!({
                            "type": "storesCleared", "data": { "clearedHostsOrPaths": [HOST] },
                        }),
                    );
                } else {
                    let added: Vec<_> = current
                        .keys()
                        .filter(|key| !previous.contains_key(*key))
                        .collect();
                    let changed: Vec<_> = current
                        .iter()
                        .filter(|(key, value)| previous.get(*key).is_some_and(|old| old != *value))
                        .map(|(key, _)| key)
                        .collect();
                    let deleted: Vec<_> = previous
                        .keys()
                        .filter(|key| !current.contains_key(*key))
                        .collect();
                    let mut data = json!({});
                    for (operation, names) in
                        [("added", added), ("changed", changed), ("deleted", deleted)]
                    {
                        if !names.is_empty() {
                            data[operation] = json!({ actor: { HOST: names } });
                        }
                    }
                    self.send(actor, json!({ "type": "storesUpdate", "data": data }));
                }
            } else {
                self.resource(
                    resource,
                    vec![json!({
                        "actor": actor,
                        "resourceType": resource,
                        "resourceKey": actor,
                        "resourceId": actor,
                        "hosts": { HOST: [] },
                        "traits": {
                            "supportsAddItem": true,
                            "supportsRemoveItem": true,
                            "supportsRemoveAll": true,
                        },
                    })],
                );
            }
            self.storage.0.insert(actor.into(), current);
        }
        Ok(())
    }

    pub(super) fn storage_request(&mut self, ctx: Ctx<'_>, request: Request<'_>) -> Response {
        let packet = request.packet;
        let bad = |message: &str| ("badParameterType", message.to_owned());
        let text = |field: &str| {
            packet[field]
                .as_str()
                .ok_or_else(|| bad("Storage arguments must be strings"))
        };
        let host = if request.method == "editItem" {
            &packet["data"]["host"]
        } else {
            &packet["host"]
        };
        if request.method != "getFields" && host != HOST {
            return Err(bad("Unknown storage host"));
        }
        if request.method == "getFields" {
            return Ok(Some(json!({ "value": [
                { "name": "name", "editable": true },
                { "name": "value", "editable": true },
            ] })));
        }
        if request.method == "getStoreObjects" {
            let options = &packet["options"];
            if !options.is_null() && !options.is_object() {
                return Err(bad("options must be an object"));
            }
            let number = |key: &str, default| -> Result<usize, (&'static str, String)> {
                if options[key].is_null() {
                    return Ok(default);
                }
                options[key]
                    .as_u64()
                    .and_then(|number| usize::try_from(number).ok())
                    .ok_or_else(|| bad("Storage offsets and sizes must be nonnegative integers"))
            };
            let offset = number("offset", 0)?;
            let size = number("size", 50)?.min(50);
            let sort = options["sortOn"].as_str().unwrap_or("name");
            if !["name", "value"].contains(&sort) {
                return Err(bad("sortOn must be name or value"));
            }
            let names = if packet["names"].is_null() {
                None
            } else {
                Some(
                    packet["names"]
                        .as_array()
                        .ok_or_else(|| bad("names must be an array of strings"))?
                        .iter()
                        .map(|name| {
                            name.as_str()
                                .ok_or_else(|| bad("names must contain strings"))
                        })
                        .collect::<Result<Vec<_>, _>>()?,
                )
            };
            let current = entries(ctx, request.actor).map_err(|error| ("storageError", error))?;
            let mut rows: Vec<_> = current
                .iter()
                .filter(|(key, _)| {
                    names
                        .as_ref()
                        .is_none_or(|names| names.contains(&key.as_str()))
                })
                .collect();
            if sort == "value" {
                rows.sort_by(|(left_key, left), (right_key, right)| {
                    left.cmp(right).then(left_key.cmp(right_key))
                });
            }
            let total = rows.len();
            let data: Vec<_> = rows
                .into_iter()
                .skip(offset)
                .take(size)
                .map(|(name, value)| json!({ "name": name, "value": value }))
                .collect();
            return Ok(Some(
                json!({ "total": total, "offset": offset, "data": data }),
            ));
        }
        let (method, name, value) = match request.method {
            "addItem" => ("set", text("guid")?.to_owned(), "value".into()),
            "removeItem" => ("remove", text("name")?.to_owned(), String::new()),
            "removeAll" => ("clear", String::new(), String::new()),
            "editItem" => {
                let data = &packet["data"];
                let name = data["items"]["name"]
                    .as_str()
                    .ok_or_else(|| bad("Item name must be a string"))?;
                let value = data["items"]["value"]
                    .as_str()
                    .ok_or_else(|| bad("Item value must be a string"))?;
                match data["field"].as_str() {
                    Some("name") => {
                        let old = data["oldValue"]
                            .as_str()
                            .ok_or_else(|| bad("oldValue must be a string"))?;
                        ("rename", old.to_owned(), json!([name, value]).to_string())
                    }
                    Some("value") => ("set", name.to_owned(), value.to_owned()),
                    _ => return Err(bad("Unknown storage field")),
                }
            }
            _ => return Err(request.unsupported()),
        };
        super::super::storage::call(ctx, request.actor, method, &name, &value)
            .map_err(|error| ("storageError", error))?;
        Ok(Some(json!({})))
    }
}
