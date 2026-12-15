// Lexical module adapters for explicitly selected sites only. Keep a real
// Document/Node for native DOM APIs, while the router reads logical URLs.
const nativeGlobal=globalThis;
const nativeDocument=nativeGlobal.document;
const baseWindow=nativeGlobal.__SITEPORT_PAGE_WINDOW__||nativeGlobal;
const pageWindow=nativeDocument?new Proxy(baseWindow,{get(target,key){
 if(key==='document')return nativeDocument;
 if(key==='window'||key==='self'||key==='globalThis')return pageWindow;
 return Reflect.get(target,key,target);
}}):undefined;
const pageSelf=pageWindow||nativeGlobal;
const pageDocument=nativeDocument;
const pageLocation=nativeGlobal.__SITEPORT_PAGE_LOCATION__||baseWindow.location;
if(nativeDocument&&baseWindow!==nativeGlobal){
 // Per-document configurable getters, never fake a Document with a Proxy.
 Object.defineProperty(nativeDocument,'defaultView',{configurable:true,get:()=>pageWindow});
 Object.defineProperty(nativeDocument,'baseURI',{configurable:true,get:()=>baseWindow.document.baseURI});
}
function pageImportURL(value,base){
 const route=nativeGlobal.__SITEPORT_IMPORT_URL__;
 if(typeof route!=='function')throw new Error('SitePort module transport is unavailable');
 return route(value,base);
}

export {pageWindow,pageSelf,pageDocument,pageLocation,pageImportURL};
