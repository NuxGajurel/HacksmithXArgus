const sysDark=matchMedia("(prefers-color-scheme: dark)");
function theme(){document.documentElement.dataset.theme=localStorage.getItem("argus-theme")||(sysDark.matches?"dark":"light");dispatchEvent(new Event("themechange"))}
theme();sysDark.addEventListener("change",theme);addEventListener("storage",e=>{if(e.key==="argus-theme")theme()});
