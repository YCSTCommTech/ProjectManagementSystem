/* JARVIS auto graphics — shared loader for every template in /graphics/<template>/.
   Each template page calls JarvisGfx.start('<template>', draw). draw(item) gets {title, words:[lines]} or null.
   Which item: ?n=1 (1st of today's, rundown order), ?n=2, … Preview from JARVIS: ?ann=<id> (uses the opener window).
   Test without data: ?title=Hello&words=Line one|Line two */
(function(){
  const q=new URLSearchParams(location.search), CFG=window.JARVIS_CONFIG||{};
  function fitStage(){ // keeps the 1920x1080 stage scaled to any window (vMix web source = exactly 1920x1080)
    const s=Math.min(innerWidth/1920, innerHeight/1080), st=document.getElementById('stage');
    if(st) st.style.transform=`translate(${(innerWidth-1920*s)/2}px,${(innerHeight-1080*s)/2}px) scale(${s})`;
  }
  addEventListener('resize',fitStage);
  window.JarvisGfx={ start(tpl, draw){
    fitStage();
    let last='';
    const show=it=>{ const sig=JSON.stringify(it); if(sig===last) return; last=sig;
      if(document.fonts&&document.fonts.ready) document.fonts.ready.then(()=>draw(it)); else draw(it); };
    if(q.has('title')||q.has('words')){ show({title:q.get('title')||'', words:(q.get('words')||'').split('|').filter(Boolean)}); return; }
    if(q.has('ann')){ try{ const it=window.opener&&window.opener.jarvisGfxItem&&window.opener.jarvisGfxItem(q.get('ann'),q.get('d')); show(it||null); }catch(e){ show(null); } return; }
    const n=Math.max(1, parseInt(q.get('n')||'1',10)||1);
    async function pull(){
      if(!CFG.url||!CFG.anonKey) return;
      try{
        const r=await fetch(CFG.url.replace(/\/$/,'')+'/rest/v1/rpc/jarvis_graphics',{method:'POST',cache:'no-store',
          headers:{apikey:CFG.anonKey,Authorization:'Bearer '+CFG.anonKey,'Content-Type':'application/json'},body:JSON.stringify({p_tpl:tpl})});
        if(!r.ok) return; const j=await r.json(); const items=(j&&j.items)||[];
        show(items[n-1]||null);
      }catch(e){} // keep showing the last graphic if the internet drops
    }
    pull(); setInterval(pull,10000);
  }};
  // Shrinks a box's font until its content fits (width and height). Returns the size used.
  window.JarvisGfx.fit=function(el,start,min,maxW,maxH){
    let fs=start; el.style.fontSize=fs+'px';
    while(fs>min && (el.scrollWidth>maxW || (maxH && el.scrollHeight>maxH))){ fs-=2; el.style.fontSize=fs+'px'; }
    return fs;
  };
})();
