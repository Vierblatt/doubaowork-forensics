from doubaowork_forensics import transcript as tr


def _blocks(text):
    return {"values": [{"content": {"text_block": {"text": text}}}]}


def test_message_body_extracts_text_and_checklist():
    moa = '{"items":[{"subject":"扫描敏感文件","status":3},{"subject":"补测试","status":1}]}'
    m = {"extra": {"content_blocks_v2": _blocks("工作汇报：CI 已通过"), "moa_task_": moa}}
    body = tr.message_body(m)
    assert "工作汇报：CI 已通过" in body
    assert "- [x] 扫描敏感文件" in body and "- [ ] 补测试" in body


def test_collect_sessions_dedupes_longest():
    task = {
        "mainTaskDataMap": {
            "s1": {
                "sentMessages": {"m1": {"extra": {"create_time": "100", "content_blocks_v2": _blocks("开始干活了")}}},
                "receivedMessages": {
                    "m2": {"extra": {"create_time": "200", "content_blocks_v2": _blocks("短版本汇报")}},
                },
            }
        }
    }
    task2 = {
        "mainTaskDataMap": {
            "s1": {
                "receivedMessages": {
                    "m2": {"extra": {"create_time": "200", "content_blocks_v2": _blocks("短版本汇报：更长的完整版本增加了很多细节")}},
                },
            }
        }
    }
    sessions = tr.collect_sessions([{"value": task}, {"value": task2}])
    assert "s1" in sessions
    bodies = list(sessions["s1"].values())
    assert any("更长的完整版本" in b for b in bodies)
    assert any("开始干活了" in b for b in bodies)
    text = tr.render_transcript(sessions)
    assert "工作会话 s1" in text and "[SENT]" in text and "[RECV]" in text


def test_conversation_list():
    rec = {"value": {"value": {"schema": "conversation-list-data-overall-v2", "data": {"conversations": {"values": [
        {"conversation_id": "42", "name": "了解项目上下文", "update_time": 20, "project_reference": {"project_id": "p1"}},
    ]}}}}}
    convs = tr.conversations_from_records([rec])
    assert len(convs) == 1 and convs[0]["name"] == "了解项目上下文" and convs[0]["project_id"] == "p1"
