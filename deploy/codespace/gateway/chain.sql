-- FreeLLMAPI chain seed: the keyless failover chain ARTEX runs on.
-- Apply after the gateway's own schema exists: sqlite3 data/freeapi.db < chain.sql
-- Idempotent: every insert is guarded, so re-running changes nothing.

INSERT INTO models (platform,model_id,display_name,intelligence_rank,speed_rank,size_label,monthly_token_budget,context_window,enabled,supports_vision,supports_tools,source)
SELECT 'kilo','z-ai/glm-5.3:free','GLM 5.3 (Kilo free)',88,4,'Large','free · 200/hr per IP',1000000,1,0,1,'catalog'
WHERE NOT EXISTS (SELECT 1 FROM models WHERE platform='kilo' AND model_id='z-ai/glm-5.3:free');

INSERT INTO profiles (name,emoji,color,type,is_favorite,sort_order,auto_sort,created_at,auto_include_new_models,routing_strategy)
SELECT 'artex','🎯','#0ea5e9','custom',0,2,'',datetime('now'),0,'priority'
WHERE NOT EXISTS (SELECT 1 FROM profiles WHERE lower(name)='artex');

-- Chain order: GLM 5.3 first (the only keyless route to the class he named),
-- then Kilo and OVH interleaved so one Kilo-wide 429 cannot empty the chain.
INSERT INTO profile_models (profile_id,model_db_id,priority,enabled,disabled_by_retirement)
SELECT p.id,m.id,10,1,0 FROM profiles p, models m
WHERE lower(p.name)='artex' AND m.model_id='z-ai/glm-5.3:free'
AND NOT EXISTS (SELECT 1 FROM profile_models pm WHERE pm.profile_id=p.id AND pm.model_db_id=m.id);
INSERT INTO profile_models (profile_id,model_db_id,priority,enabled,disabled_by_retirement)
SELECT p.id,m.id,20,1,0 FROM profiles p, models m
WHERE lower(p.name)='artex' AND m.model_id='gpt-oss-120b'
AND NOT EXISTS (SELECT 1 FROM profile_models pm WHERE pm.profile_id=p.id AND pm.model_db_id=m.id);
INSERT INTO profile_models (profile_id,model_db_id,priority,enabled,disabled_by_retirement)
SELECT p.id,m.id,30,1,0 FROM profiles p, models m
WHERE lower(p.name)='artex' AND m.model_id='kilo-auto/free'
AND NOT EXISTS (SELECT 1 FROM profile_models pm WHERE pm.profile_id=p.id AND pm.model_db_id=m.id);
INSERT INTO profile_models (profile_id,model_db_id,priority,enabled,disabled_by_retirement)
SELECT p.id,m.id,40,1,0 FROM profiles p, models m
WHERE lower(p.name)='artex' AND m.model_id='Qwen3.5-397B-A17B'
AND NOT EXISTS (SELECT 1 FROM profile_models pm WHERE pm.profile_id=p.id AND pm.model_db_id=m.id);
INSERT INTO profile_models (profile_id,model_db_id,priority,enabled,disabled_by_retirement)
SELECT p.id,m.id,50,1,0 FROM profiles p, models m
WHERE lower(p.name)='artex' AND m.model_id='openrouter/free'
AND NOT EXISTS (SELECT 1 FROM profile_models pm WHERE pm.profile_id=p.id AND pm.model_db_id=m.id);
INSERT INTO profile_models (profile_id,model_db_id,priority,enabled,disabled_by_retirement)
SELECT p.id,m.id,60,1,0 FROM profiles p, models m
WHERE lower(p.name)='artex' AND m.model_id='gpt-oss-20b'
AND NOT EXISTS (SELECT 1 FROM profile_models pm WHERE pm.profile_id=p.id AND pm.model_db_id=m.id);
INSERT INTO profile_models (profile_id,model_db_id,priority,enabled,disabled_by_retirement)
SELECT p.id,m.id,70,1,0 FROM profiles p, models m
WHERE lower(p.name)='artex' AND m.model_id='nvidia/nemotron-3.5-lightning:free'
AND NOT EXISTS (SELECT 1 FROM profile_models pm WHERE pm.profile_id=p.id AND pm.model_db_id=m.id);
INSERT INTO profile_models (profile_id,model_db_id,priority,enabled,disabled_by_retirement)
SELECT p.id,m.id,80,1,0 FROM profiles p, models m
WHERE lower(p.name)='artex' AND m.model_id='nvidia/nemotron-3-ultra-550b-a55b:free'
AND NOT EXISTS (SELECT 1 FROM profile_models pm WHERE pm.profile_id=p.id AND pm.model_db_id=m.id);

-- The dead route that proves failover on demand: chain 'artex-failover' puts an
-- unroutable Kilo model first, so a request must fall through to the second member.
INSERT INTO models (platform,model_id,display_name,intelligence_rank,speed_rank,size_label,enabled,supports_tools,source)
SELECT 'kilo','dead/route-does-not-exist-xyz','Dead route (failover proof)',1,1,'Small',1,0,'catalog'
WHERE NOT EXISTS (SELECT 1 FROM models WHERE model_id='dead/route-does-not-exist-xyz');
INSERT INTO profiles (name,emoji,color,type,is_favorite,sort_order,auto_sort,created_at,auto_include_new_models,routing_strategy)
SELECT 'artex-failover','🔁','#f97316','custom',0,1,'',datetime('now'),0,'priority'
WHERE NOT EXISTS (SELECT 1 FROM profiles WHERE lower(name)='artex-failover');
INSERT INTO profile_models (profile_id,model_db_id,priority,enabled,disabled_by_retirement)
SELECT p.id,m.id,10,1,0 FROM profiles p, models m WHERE lower(p.name)='artex-failover' AND m.model_id='dead/route-does-not-exist-xyz'
AND NOT EXISTS (SELECT 1 FROM profile_models pm WHERE pm.profile_id=p.id AND pm.model_db_id=m.id);
INSERT INTO profile_models (profile_id,model_db_id,priority,enabled,disabled_by_retirement)
SELECT p.id,m.id,20,1,0 FROM profiles p, models m WHERE lower(p.name)='artex-failover' AND m.model_id='z-ai/glm-5.3:free'
AND NOT EXISTS (SELECT 1 FROM profile_models pm WHERE pm.profile_id=p.id AND pm.model_db_id=m.id);
