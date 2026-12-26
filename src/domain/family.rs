//! 勒索家族识别与解密器匹配结果 / Ransomware family attribution
//!
//! P2 能力：从加密后缀、勒索信文件名与勒索信正文片段推断勒索家族，
//! 再给出「是否有公开解密器 / 需走执法密钥库 / 只能靠备份」的现实结论
//!
//! 判定原则：证据可复核（每条候选都带命中的后缀、文件与文本片段），
//! 不凭单一后缀下结论，不承诺无公开解密器的家族可以解

use std::path::PathBuf;

/// 一个候选家族（含证据与处置建议）
#[derive(Clone, Debug, Default, PartialEq)]
pub struct FamilyCandidate {
    pub id: String,
    pub name: String,
    /// 证据得分：后缀命中、勒索信文件名命中、正文片段命中加权
    pub score: u32,
    /// 命中的证据列表（人类可读）
    pub evidence: Vec<String>,
    /// 可用解密器 / 密钥渠道
    pub decryptor: String,
    /// 建议动作
    pub action: String,
    /// 参考链接（厂商解密说明 / 执法公告）
    pub url: String,
}

impl FamilyCandidate {
    pub fn summary(&self) -> String {
        format!("{}（{} 分）→ {}", self.name, self.score, self.decryptor)
    }

    pub fn to_json(&self) -> serde_json::Value {
        serde_json::json!({
            "id": self.id,
            "name": self.name,
            "score": self.score,
            "evidence": self.evidence,
            "decryptor": self.decryptor,
            "action": self.action,
            "url": self.url,
        })
    }
}

/// 勒索信证据
#[derive(Clone, Debug, Default, PartialEq)]
pub struct NoteEvidence {
    pub file: String,
    pub path: PathBuf,
    /// 命中的文本片段或文件名规则
    pub marker: String,
}

impl NoteEvidence {
    pub fn summary(&self) -> String {
        format!("{} · 命中「{}」", self.file, self.marker)
    }

    pub fn to_json(&self) -> serde_json::Value {
        serde_json::json!({
            "file": self.file,
            "path": self.path.display().to_string(),
            "marker": self.marker,
        })
    }
}

/// 一次家族识别结果
#[derive(Clone, Debug, Default)]
pub struct FamilyReport {
    pub dir: PathBuf,
    /// 目录内疑似被加密的文件数
    pub encrypted_files: usize,
    /// 出现过的勒索后缀（按文件数降序，最多 8 个）
    pub exts: Vec<String>,
    /// 勒索信证据
    pub notes: Vec<NoteEvidence>,
    /// 候选家族（按得分降序，最多 5 个）
    pub candidates: Vec<FamilyCandidate>,
    /// 打包好的待提交样本目录
    pub package: Option<PathBuf>,
    pub report: Option<PathBuf>,
    pub message: String,
}

impl FamilyReport {
    pub fn to_json(&self) -> serde_json::Value {
        serde_json::json!({
            "kind": "ransomware_family_attribution",
            "created_at": chrono::Local::now().to_rfc3339(),
            "platform": crate::platform::platform_name(),
            "dir": self.dir.display().to_string(),
            "encrypted_files": self.encrypted_files,
            "exts": self.exts,
            "notes": self.notes.iter().map(|n| n.to_json()).collect::<Vec<_>>(),
            "candidate_count": self.candidates.len(),
            "candidates": self.candidates.iter().map(|c| c.to_json()).collect::<Vec<_>>(),
            "package": self.package.as_ref().map(|p| p.display().to_string()),
            "message": self.message,
            "notice": "家族结论基于后缀与勒索信特征，最终以样本研判为准；样本仅用于提交解密渠道",
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn candidate_summary_and_json() {
        let c = FamilyCandidate {
            id: "stop_djvu".into(),
            name: "STOP / Djvu".into(),
            score: 19,
            evidence: vec![".djvu 后缀 3 个".into(), "_readme.txt".into()],
            decryptor: "Emsisoft Decryptor for STOP Djvu".into(),
            action: "先用离线解密器".into(),
            url: "https://example.com".into(),
        };
        assert!(c.summary().contains("19 分"));
        let v = c.to_json();
        assert_eq!(v["id"], "stop_djvu");
        assert_eq!(v["evidence"].as_array().unwrap().len(), 2);
    }

    #[test]
    fn note_summary_and_json() {
        let n = NoteEvidence {
            file: "_readme.txt".into(),
            path: PathBuf::from("/tmp/_readme.txt"),
            marker: "all your files like photos".into(),
        };
        assert!(n.summary().contains("_readme.txt"));
        assert_eq!(n.to_json()["marker"], "all your files like photos");
    }

    #[test]
    fn report_json_has_candidates() {
        let r = FamilyReport {
            encrypted_files: 3,
            exts: vec![".djvu".into()],
            candidates: vec![FamilyCandidate {
                id: "stop_djvu".into(),
                name: "STOP / Djvu".into(),
                score: 9,
                ..Default::default()
            }],
            ..Default::default()
        };
        let v = r.to_json();
        assert_eq!(v["kind"], "ransomware_family_attribution");
        assert_eq!(v["candidate_count"], 1);
        assert_eq!(v["candidates"][0]["id"], "stop_djvu");
    }
}
