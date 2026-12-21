// Marks display equations that overflow their column so that the scroll hint appears. Mathematics is rendered at build time.
const equationScrollers = [...document.querySelectorAll('.equation-scroll')];
const showEquationOverflow = () => {
  for (const scroller of equationScrollers) {
    const overflow = scroller.scrollWidth > scroller.clientWidth + 1;
    const equation = scroller.closest('.equation');
    equation.classList.toggle('is-scrollable', overflow);
    equation.querySelector('.equation-hint').hidden = !overflow;
  }
};
if (equationScrollers.length) {
  if (typeof ResizeObserver !== 'undefined') {
    const resizeObserver = new ResizeObserver(showEquationOverflow);
    equationScrollers.forEach(scroller => resizeObserver.observe(scroller));
  } else {
    window.addEventListener('resize', showEquationOverflow);
  }
  document.fonts.ready.then(showEquationOverflow);
  showEquationOverflow();
}
