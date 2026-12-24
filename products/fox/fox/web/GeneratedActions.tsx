import React from 'react';
import type {GeneratedAction} from './xmlMappingPresentation';

export default function GeneratedActions({actions}:{actions:GeneratedAction[]}) {
 return <details style={{overflowWrap:'anywhere'}}>
  <summary>What to try in APEX ({actions.length})</summary>
  <p>These actions were generated for saved synthetic data. They have not been runtime verified or accepted by the business. Test each result in APEX and ask the business owner to review it.</p>
  {actions.map((action,i)=><section key={i}>
   <h4>{action.form} · {action.screen}</h4>
   {action.kind==='parent_detail_total'?<p>On parent report page {action.page}, check that {action.field} totals {action.related_field} from {action.related_screen}. With no matching details, the total should be zero.</p>:<p>On report page {action.page}, select <strong>Choose parent</strong>. Find a row in {action.related_screen} and select <strong>Show matching details</strong>. On page {action.destination}, check that every {action.screen}.{action.field} matches the selected {action.related_screen}.{action.related_field}. The original report remains unfiltered.</p>}
  </section>)}
 </details>;
}
