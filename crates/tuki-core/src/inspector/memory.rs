//! Heap captures use real LibGC cells and edges. Capture-local IDs never become
//! live VM handles. Firefox snapshots contain no invented allocation stacks.

use crate::values::Ctx;
use serde_json::{Value, json};
use std::collections::{BTreeMap, HashMap, VecDeque};

pub(super) struct HeapGraph {
    pub nodes: Vec<Value>,
    parents: HashMap<u64, Option<u64>>,
}

impl HeapGraph {
    pub fn capture(ctx: Ctx<'_>) -> Result<Self, String> {
        let graph = super::backend::heap_json(ctx, true)?;
        let graph = graph
            .as_object()
            .ok_or("LibGC returned an invalid reference graph")?;
        let ids: BTreeMap<_, _> = graph
            .keys()
            .filter(|key| key.as_str() != "stack_frames")
            .enumerate()
            .map(|(index, key)| (key.clone(), index as u64 + 1))
            .collect();
        if ids.len() > 1_000_000 {
            return Err("Heap graph exceeds one million nodes".into());
        }
        let mut nodes = Vec::with_capacity(ids.len());
        let mut children = HashMap::new();
        let mut parents = HashMap::new();
        let mut queue = VecDeque::new();
        for (address, id) in &ids {
            let node = &graph[address];
            let edges = node["edges"]
                .as_array()
                .ok_or("Invalid LibGC graph edges")?
                .iter()
                .map(|edge| {
                    edge.as_str()
                        .and_then(|edge| ids.get(edge))
                        .copied()
                        .ok_or_else(|| "LibGC graph contains a missing edge target".to_owned())
                })
                .collect::<Result<Vec<_>, _>>()?;
            if node.get("root").is_some() {
                parents.insert(*id, None);
                queue.push_back(*id);
            }
            children.insert(*id, edges.clone());
            nodes.push(json!({
                "id": id,
                "className": node["class_name"],
                "edges": edges,
                "root": node.get("root"),
                "cellSize": node["cell_size"],
                "externalSize": node["external_size"],
                "cellKind": node["cell_kind"],
            }));
        }
        while let Some(parent) = queue.pop_front() {
            for child in &children[&parent] {
                if let std::collections::hash_map::Entry::Vacant(entry) = parents.entry(*child) {
                    entry.insert(Some(parent));
                    queue.push_back(*child);
                }
            }
        }
        Ok(Self { nodes, parents })
    }

    pub fn retaining_path(&self, id: u64) -> Option<Vec<u64>> {
        let mut path = vec![id];
        let mut current = id;
        while let Some(parent) = *self.parents.get(&current)? {
            path.push(parent);
            current = parent;
        }
        path.reverse();
        Some(path)
    }
}
