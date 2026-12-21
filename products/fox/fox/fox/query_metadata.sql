-- FOX: Oracle dictionary metadata only. Review before using an approved snapshot.
-- Bind fox_operation to the 64-character operation_id in query-actions.json.
-- Bind fox_context to a non-sensitive snapshot alias (A-Z, digits and underscore).
-- Bind exact resolved owner and object name pairs in the request's tables order.
-- 1 and 2 are the inputs; 3 is the work table. Confirm names and synonyms first.
-- Save the one output column as plain text without headings, wrapping or row counts.
-- Never attach this SELECT. Return its comment lines for review, not customer rows.
with requested (slot_no, owner_name, object_name) as (
    select 1, :fox_owner_1, :fox_table_1 from dual union all
    select 2, :fox_owner_2, :fox_table_2 from dual union all
    select 3, :fox_owner_3, :fox_table_3 from dual
), context_info as (
    select :fox_operation op, :fox_context ref_code,
           to_char(sys_extract_utc(systimestamp),'YYYYMMDDHH24MISS') observed
    from dual
), fields as (
    select r.slot_no, c.owner, c.table_name, c.column_name, c.nullable,
           case
             when c.data_type='VARCHAR2' and c.char_used='B' then 'B'||c.data_length
             when c.data_type='VARCHAR2' and c.char_used='C' then 'C'||c.char_length
             when c.data_type='NUMBER' and c.data_precision is null and c.data_scale is null then 'N'
             when c.data_type='NUMBER' and c.data_precision is not null and c.data_scale is not null
               then 'N'||c.data_precision||':'||c.data_scale
             when c.data_type='DATE' then 'D'
             else 'UNSUPPORTED'
           end type_code,
           case when c.virtual_column='YES' then 'V'
                when c.default_length is not null then 'D' else 'P' end extra_code,
           row_number() over (partition by r.slot_no order by c.internal_column_id) pos,
           count(*) over (partition by r.slot_no) total
    from requested r
    join all_tab_cols c on c.owner=r.owner_name and c.table_name=r.object_name
    where c.user_generated='YES'
), lines as (
    select 0 slot_no, 0 pos,
           case when regexp_like(op,'^[a-f0-9]{64}$','c')
                  and regexp_like(ref_code,'^[A-Z][A-Z0-9_]{0,39}$','c')
                then '-- FOX-META-1 '||op||' '||ref_code||' '||observed||' REVIEW_REQUIRED'
                else '-- INVALID REQUEST' end evidence
    from context_info
    union all
    select r.slot_no, f.pos,
           case when regexp_like(i.op,'^[a-f0-9]{64}$','c')
                  and regexp_like(i.ref_code,'^[A-Z][A-Z0-9_]{0,39}$','c')
                  and regexp_like(f.owner,'^[A-Z][A-Z0-9_$#]{0,127}$','c')
                  and regexp_like(f.table_name,'^[A-Z][A-Z0-9_$#]{0,127}$','c')
                  and regexp_like(f.column_name,'^[A-Z][A-Z0-9_$#]{0,127}$','c')
                then '-- FIELD '||i.op||' '||i.ref_code||' '||i.observed||' '||r.slot_no||' '||f.pos||'/'||f.total||' '||
                     f.owner||'.'||f.table_name||' '||f.column_name||' '||
                     f.type_code||' '||f.nullable||' '||f.extra_code
                else '-- CHECK OBJECT '||r.slot_no end
    from requested r left join fields f on f.slot_no=r.slot_no cross join context_info i
    union all
    select 4, 0, case when regexp_like(op,'^[a-f0-9]{64}$','c')
                      then '-- END '||op else '-- INVALID REQUEST' end
    from context_info
)
select evidence from lines order by slot_no, pos;
