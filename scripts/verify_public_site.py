"""Public-only browser checks. No operational API, database or credentials."""
from pathlib import Path
import re
import subprocess
import time
from urllib.request import urlopen

from playwright.sync_api import sync_playwright, expect

ROOT = Path(__file__).resolve().parents[1]
OUTPUT = ROOT / "docs" / "screenshots"
URL = "http://127.0.0.1:4173"
HEADING = "From first login to last command."


def main():
    # Use a plain static server: no Vite API proxy and no operational service.
    import sys
    dist = ROOT / "frontend" / "dist-public"
    assert (dist / "index.html").is_file(), "Run npm --prefix frontend run build:public first"
    assert not (dist / "workspace.html").exists(), "Public output includes operational entry point"
    javascript_bytes = sum(path.stat().st_size for path in dist.rglob("*.js"))
    assert 0 < javascript_bytes < 1_500_000, f"Public JS budget exceeded: {javascript_bytes}"
    print(f"Public JavaScript total (uncompressed): {javascript_bytes} bytes")
    OUTPUT.mkdir(parents=True, exist_ok=True)
    with subprocess.Popen([sys.executable, "-m", "http.server", "4173", "--bind", "127.0.0.1", "--directory", str(dist)],
                          stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL) as process:
        try:
            deadline = time.monotonic() + 20
            while True:
                try:
                    with urlopen(URL, timeout=1):
                        break
                except OSError:
                    if time.monotonic() >= deadline or process.poll() is not None:
                        raise
                    time.sleep(.25)
            with sync_playwright() as playwright:
                browser = playwright.chromium.launch()
                for width,height in [(1920,1080),(1440,900),(1280,720),(768,1024),(390,844),(320,720)]:
                    context = browser.new_context(viewport={"width":width,"height":height},reduced_motion="reduce")
                    page = context.new_page()
                    requests = []
                    errors = []
                    page.on("request",lambda request: requests.append(request.url))
                    page.on("pageerror",lambda error: errors.append(str(error)))
                    page.goto(URL,wait_until="networkidle")
                    expect(page.get_by_role("heading", level=1)).to_have_accessible_name(HEADING)
                    expect(page.locator(".site-header .signin-link")).to_be_visible()
                    expect(page.locator(".hero-footnote")).to_contain_text("No sign-in required")
                    assert page.evaluate("document.documentElement.scrollWidth <= innerWidth")
                    if width >= 1100:
                        assert page.evaluate("""() => Array.from(document.querySelectorAll(".hero-line")).every(line => line.getBoundingClientRect().height <= parseFloat(getComputedStyle(line).lineHeight)*1.2 && line.scrollWidth <= line.clientWidth+1)"""), f"Desktop hero headline wraps at {width}px"
                    assert page.evaluate("""() => {
                        const cue=document.querySelector(".scroll-cue").getBoundingClientRect();
                        const hero=document.querySelector(".hero").getBoundingClientRect();
                        const copy=document.querySelector(".hero-copy").getBoundingClientRect();
                        const buttons=document.querySelector(".hero-actions").getBoundingClientRect();
                        const foot=document.querySelector(".hero-footnote").getBoundingClientRect();
                        const heading=document.querySelector(".hero h1").getBoundingClientRect();
                        return cue.top >= Math.max(copy.bottom, buttons.bottom, foot.bottom) - 1 && cue.bottom <= hero.bottom + 1 && Math.abs(cue.left+cue.width/2-(hero.left+hero.width/2)) < 3 && heading.left >= 0 && heading.right <= innerWidth + 1;
                    }"""), f"Hero scroll affordance or heading geometry invalid at {width}px"
                    assert page.locator("link[rel=icon]").get_attribute("href") == "/favicon.svg?v=hn3"
                    with urlopen(URL+"/favicon.svg",timeout=3) as response:
                        assert b"Honeynet signal mark" in response.read()
                    assert page.evaluate("""() => {
                        const lum = color => { const rgb=color.match(/[0-9.]+/g).slice(0,3).map(x=>+x/255).map(x=>x<=.04045?x/12.92:((x+.055)/1.055)**2.4); return .2126*rgb[0]+.7152*rgb[1]+.0722*rgb[2]; };
                        const button=getComputedStyle(document.querySelector(".hero .button-primary"));
                        const a=lum(button.color),b=lum(button.backgroundColor);
                        const root=getComputedStyle(document.documentElement);
                        const c=lum(root.color),d=lum(root.backgroundColor);
                        return (Math.max(a,b)+.05)/(Math.min(a,b)+.05)>=4.5 && (Math.max(c,d)+.05)/(Math.min(c,d)+.05)>=4.5;
                    }"""), "Primary button or base text contrast below 4.5:1"
                    assert page.evaluate("getComputedStyle(document.querySelector('.cap-flow')).animationName") == "none"
                    assert page.locator("video").count() == 0
                    expect(page.locator(".network-scene")).to_have_attribute("data-motion","static")
                    expect(page.locator(".story-pipeline")).to_have_attribute("data-story-state","static")
                    assert page.locator(".cap-art[data-story-state=static]").count() == 3
                    expect(page.get_by_role("button",name="Replay illustrative pipeline")).not_to_be_visible()
                    expect(page.locator(".network-motion-control")).not_to_be_visible()
                    expect(page.get_by_role("img", name=re.compile("Sample session"))).to_be_visible()
                    assert page.locator(".network-scene").evaluate("el => !el.getAnimations({subtree:true}).length")
                    menu = page.locator("#main-navigation")
                    toggle = page.get_by_role("button", name="Open menu")
                    if width <= 880:
                        toggle.focus()
                        page.keyboard.press("Enter")
                        expect(menu.get_by_role("link", name="Platform", exact=True)).to_be_focused()
                        page.keyboard.press("Escape")
                        expect(toggle).to_be_focused()
                        expect(menu).not_to_be_visible()
                        toggle.click()
                        page.locator(".hero-footnote").click()
                        expect(menu).not_to_be_visible()
                    for label, target in [
                        ("Platform", "platform"), ("How it works", "how-it-works"),
                        ("Demo", "demo"), ("BLACKGRID", "blackgrid"), ("About", "about"),
                    ]:
                        if width <= 880:
                            toggle.click()
                            expect(page.get_by_role("navigation", name="Mobile navigation")).to_be_visible()
                        link = menu.get_by_role("link", name=label, exact=True)
                        expect(link).to_have_attribute("href", "#" + target)
                        link.click()
                        expect(page.locator("#" + target)).to_be_focused()
                        expect(menu.locator('[aria-current="location"]')).to_have_attribute("href", "#" + target)
                        assert page.locator("#" + target).evaluate(
                            "(el) => el.getBoundingClientRect().top >= document.querySelector('.site-header').getBoundingClientRect().bottom - 1"
                        ), f"Header obscures {target} at {width}px"
                        if width <= 880:
                            expect(menu).not_to_be_visible()
                    page.get_by_role("banner").get_by_role("link", name="Honeynet home").click()
                    expect(menu.locator('[aria-current="location"]')).to_have_count(0)
                    page.get_by_role("link",name="Skip to content").focus()
                    page.keyboard.press("Enter")
                    expect(page.locator("main")).to_be_focused()
                    page.get_by_role("link",name="See how it works",exact=True).click()
                    assert page.url.endswith("#how-it-works")
                    # The selected moment must carry through from the platform to the demo.
                    timeline = page.get_by_role("group", name="Session timeline")
                    page.get_by_role("link", name="Follow the commands").click()
                    expect(timeline.get_by_role("button", name=re.compile("Identity and host"))).to_have_attribute("aria-pressed", "true")
                    timeline.get_by_role("button", name=re.compile("Session closed")).click()
                    page.get_by_role("link", name="Review this event").click()
                    expect(page.locator(".event-detail h3")).to_have_text("Quick disconnect")
                    page.get_by_role("button", name="Reset demo").click()
                    page.get_by_role("link",name="Try the demo",exact=True).click()
                    expect(page.get_by_text("SYNTHETIC DEMONSTRATION",exact=True)).to_be_visible()
                    page.get_by_label("Filter example events").select_option("RECONNAISSANCE")
                    expect(page.get_by_role("heading",name="Service discovery sequence",exact=True)).to_be_visible()
                    simulation=page.locator(".observation-simulator")
                    expect(simulation).to_have_attribute("data-simulation-state","ready")
                    expect(simulation.get_by_text("What pattern stands out?", exact=True)).to_be_visible()
                    simulation.get_by_role("button",name="Run simulation",exact=True).click()
                    expect(simulation).to_have_attribute("data-simulation-state","complete")
                    expect(simulation.locator(".observation-step[data-state=complete]")).to_have_count(5)
                    expect(simulation.get_by_text("Routine checks can look like reconnaissance.",exact=True)).to_be_visible()
                    expect(simulation.locator("progress")).to_have_attribute("value","5")
                    page.get_by_role("button",name="Mark reviewed").click()
                    expect(page.get_by_role("status")).to_have_text("1 of 3 examples reviewed")
                    page.get_by_role("button", name="Next event").click()
                    expect(page.get_by_label("Filter example events")).to_have_value("All events")
                    expect(page.locator(".event-detail h3")).to_have_text("Quick disconnect")
                    expect(page.locator(".event-detail h3")).to_be_focused()
                    page.get_by_role("button", name="Mark reviewed").click()
                    page.get_by_role("button", name="Next event").click()
                    page.get_by_role("button", name="Mark reviewed").click()
                    expect(page.get_by_role("status")).to_have_text("3 of 3 examples reviewed")
                    expect(page.get_by_role("link", name="Explore BLACKGRID")).to_have_attribute("href", "#blackgrid")
                    page.get_by_role("button",name="Reset demo").click()
                    expect(page.get_by_role("status")).to_have_text("0 of 3 examples reviewed")
                    expect(simulation).to_have_attribute("data-simulation-state","ready")
                    expect(simulation.locator("progress")).to_have_attribute("value","0")
                    # Keyboard/pointer view selection, real-image fallback, and mobile layout.
                    showcase=page.locator(".blackgrid-showcase")
                    selector=showcase.get_by_role("group",name="BLACKGRID product views")
                    if not list((dist / "images").glob("blackgrid*")):
                        expect(showcase.locator(".tour-metrics")).to_contain_text("Failed logins")
                    expect(selector.get_by_role("button",name="Threat Monitoring")).to_have_attribute("aria-pressed","true")
                    selector.get_by_role("button",name="Investigations").focus()
                    page.keyboard.press("Enter")
                    expect(showcase.locator(".showcase-view")).to_have_attribute("data-view","investigations")
                    if not list((dist / "images").glob("blackgrid-investigations.*")):
                        expect(showcase.locator(".tour-trace li")).to_have_count(3)
                    expect(selector.get_by_role("button",name="Investigations")).to_have_attribute("aria-pressed","true")
                    showcase.get_by_role("button",name="Next product view").click()
                    expect(showcase.locator(".showcase-view")).to_have_attribute("data-view","classifier")
                    showcase.get_by_role("button",name="Next product view").click()
                    expect(showcase.locator(".showcase-view")).to_have_attribute("data-view","monitoring")
                    showcase.get_by_role("button",name="Previous product view").click()
                    expect(showcase.locator(".showcase-view")).to_have_attribute("data-view","classifier")
                    if not list((dist / "images").glob("blackgrid-classifier.*")):
                        expect(showcase.locator(".showcase-capture")).to_have_attribute("data-image-state","sample")
                        expect(showcase.get_by_text("Possible discovery",exact=True)).to_be_visible()
                        expect(showcase.get_by_text("ILLUSTRATION",exact=True)).to_be_visible()
                    question = page.locator("#about summary").nth(1)
                    question.focus()
                    page.keyboard.press("Enter")
                    expect(page.locator("#about details").nth(1).locator("p")).to_be_visible()
                    page.get_by_role("link",name="Research",exact=True).click()
                    expect(page.locator("#open-source")).to_be_focused()
                    expect(page.locator(".repo-link")).to_have_attribute("href","https://github.com/jeremiahandrew033/Honeynet")
                    page.locator(".back-top").click()
                    assert page.evaluate("scrollY === 0")
                    expect(showcase.locator(".showcase-perspective")).to_have_attribute("data-perspective","idle")
                    assert showcase.locator(".showcase-product-frame").evaluate("(el) => getComputedStyle(el).transform")=="none"
                    assert not any("/api/" in url or "/demo-api/" in url for url in requests), requests
                    assert all(url.startswith(URL) for url in requests), requests
                    assert not errors, errors
                    assert page.evaluate("document.documentElement.scrollWidth <= innerWidth")
                    page.goto(URL)
                    page.screenshot(path=str(OUTPUT / f"public-{width}x{height}.png"),full_page=True)
                    context.close()
                # Standard-motion path must also render without video present.
                page=browser.new_page(viewport={"width":1440,"height":900},reduced_motion="no-preference")
                page.goto(URL,wait_until="networkidle")
                expect(page.get_by_role("heading",level=1)).to_be_visible()
                scene=page.locator(".network-scene")
                expect(scene).to_have_attribute("data-motion","running",timeout=5000)
                bounds=page.locator(".network-svg").bounding_box()
                assert bounds
                page.mouse.move(bounds["x"]+bounds["width"]*.68,bounds["y"]+bounds["height"]*.48)
                expect(scene).to_have_attribute("data-pointer","active")
                page.wait_for_function("""() => {const t=document.querySelector('.network-mesh').getAttribute('transform');return t && t!=='translate(0.00 0.00)';}""")
                page.get_by_role("button",name="Pause sample session").click()
                expect(scene).to_have_attribute("data-motion","static")
                assert scene.evaluate("""el => {
                    const animations = el.getAnimations({subtree:true}).filter(a => a instanceof CSSAnimation);
                    return animations.length > 0 && animations.every(a => a.playState === 'paused');
                }"""), "Pause must freeze the diagram and caption together"
                page.get_by_role("button",name="Resume sample session").click()
                expect(scene).to_have_attribute("data-motion","running")
                page.mouse.move(5,5)
                expect(scene).to_have_attribute("data-motion","idle",timeout=6500)
                expect(scene).to_contain_text("Session ready for review")
                page.get_by_role("button",name="Replay sample session").click()
                expect(scene).to_have_attribute("data-motion","running")
                page.locator("#demo").scroll_into_view_if_needed()
                expect(scene).to_have_attribute("data-motion","idle",timeout=5000)
                # Data saver takes priority over desktop autoplay and manual playback.
                page.add_init_script("Object.defineProperty(navigator, 'connection', {value: Object.assign(new EventTarget(), {saveData:true})})")
                page.reload(wait_until="networkidle")
                expect(scene).to_have_attribute("data-playback","static")
                expect(page.locator(".network-motion-control")).not_to_be_visible()
                # A fresh document avoids prior scrolling consuming the one-shot entrances.
                page.close()
                page=browser.new_page(viewport={"width":1440,"height":900},reduced_motion="no-preference")
                page.goto(URL,wait_until="networkidle")
                scene=page.locator(".network-scene")
                # Verify the independent scroll storytelling sequences.
                art=page.locator(".cap-art-honey")
                art.scroll_into_view_if_needed()
                expect(art).to_have_attribute("data-story-state","running",timeout=5000)
                expect(art).to_have_attribute("data-story-state","complete",timeout=5000)
                # Keyboard focus triggers a new finite illustration burst.
                page.locator(".capability-card").first.get_by_role("link").focus()
                expect(art).to_have_attribute("data-story-state","running")
                pipeline=page.locator(".story-pipeline")
                pipeline.scroll_into_view_if_needed()
                expect(art).to_have_attribute("data-story-state","complete",timeout=5000)
                expect(pipeline).to_have_attribute("data-story-state","running",timeout=5000)
                expect(pipeline).to_have_attribute("data-story-state","complete",timeout=6000)
                replay=page.get_by_role("button",name="Replay illustrative pipeline")
                replay.focus()
                page.keyboard.press("Enter")
                expect(pipeline).to_have_attribute("data-story-state","running")
                page.locator("#demo").scroll_into_view_if_needed()
                expect(pipeline).to_have_attribute("data-story-state","complete",timeout=5000)
                # Exercise actual timed simulation, pause, replay, and selection reset.
                simulation_requests=[]
                page.on("request",lambda request: simulation_requests.append(request.url))
                simulation=page.locator(".observation-simulator")
                simulation.get_by_role("button",name="Run simulation",exact=True).click()
                expect(simulation).to_have_attribute("data-simulation-state","running")
                expect(simulation.locator(".observation-step[data-state=complete]").first).to_be_visible(timeout=3000)
                simulation.get_by_role("button",name="Pause simulation",exact=True).click()
                expect(simulation).to_have_attribute("data-simulation-state","paused")
                count=simulation.locator("progress").get_attribute("value")
                page.wait_for_timeout(900)
                expect(simulation.locator("progress")).to_have_attribute("value",count)
                simulation.get_by_role("button",name="Resume simulation",exact=True).click()
                expect(simulation).to_have_attribute("data-simulation-state","complete",timeout=6000)
                expect(simulation.locator(".observation-step[data-state=complete]")).to_have_count(5)
                expect(simulation.get_by_text("Repeated failures alone cannot establish intent.",exact=True)).to_be_visible()
                simulation.get_by_role("button",name="Replay simulation",exact=True).click()
                expect(simulation).to_have_attribute("data-simulation-state","running")
                page.locator("#platform").scroll_into_view_if_needed()
                expect(simulation).to_have_attribute("data-simulation-state","paused",timeout=3000)
                page.get_by_label("Filter example events").select_option("UNUSUAL BEHAVIOR")
                expect(simulation).to_have_attribute("data-simulation-state","ready")
                simulation.get_by_role("button",name="Run simulation",exact=True).click()
                simulation.get_by_role("button",name="Show result",exact=True).click()
                expect(simulation).to_have_attribute("data-simulation-state","complete")
                expect(simulation.get_by_text("A short visit alone cannot confirm automation.",exact=True)).to_be_visible()
                simulation.get_by_role("button",name="Reset sequence",exact=True).click()
                expect(simulation).to_have_attribute("data-simulation-state","ready")
                simulation.get_by_role("button",name="Run simulation",exact=True).click()
                expect(simulation).to_have_attribute("data-simulation-state","running")
                page.emulate_media(reduced_motion="reduce")
                expect(simulation).to_have_attribute("data-simulation-state","complete")
                expect(scene).to_have_attribute("data-motion","static")
                expect(pipeline).to_have_attribute("data-story-state","static")
                expect(replay).not_to_be_visible()
                assert not simulation_requests, simulation_requests
                # Showcase pointer interaction is independent of the simulation.
                page.emulate_media(reduced_motion="no-preference")
                showcase=page.locator(".blackgrid-showcase")
                perspective=showcase.locator(".showcase-perspective")
                perspective.scroll_into_view_if_needed()
                # Locator hover waits for stable, visible geometry and hit testing.
                perspective.locator(".frame-chrome").hover()
                page.mouse.move(5,5)
                perspective.locator(".showcase-capture").hover(position={"x":80,"y":65})
                expect(perspective).to_have_attribute("data-perspective","active")
                page.wait_for_function("() => Boolean(document.querySelector('.showcase-product-frame').style.getPropertyValue('--tilt-y'))")
                page.mouse.move(5,5)
                expect(perspective).to_have_attribute("data-perspective","idle")
                perspective.locator(".showcase-capture").hover(position={"x":80,"y":65})
                expect(perspective).to_have_attribute("data-perspective","active")
                page.emulate_media(reduced_motion="reduce")
                expect(perspective).to_have_attribute("data-perspective","idle")
                assert showcase.locator(".showcase-product-frame").evaluate("(el) => getComputedStyle(el).transform")=="none"
                # Stage 5: stable CTA hit targets and scroll-aware navigation.
                page.emulate_media(reduced_motion="no-preference")
                page.locator(".back-top").click()
                expect(page.locator("#top")).to_be_focused()
                progress=page.locator(".reading-progress span")
                expect(progress).to_have_attribute("data-progress","0.0000")
                cta=page.get_by_role("link",name="Try the demo",exact=True)
                cta.hover(position={"x":20,"y":20})
                expect(cta).to_have_attribute("data-micro-active","true")
                assert cta.evaluate("(el)=>Boolean(el.style.getPropertyValue('--micro-dx'))")
                page.mouse.move(5,5)
                expect(cta).not_to_have_attribute("data-micro-active","true")
                card=page.locator(".capability-card").first
                card.scroll_into_view_if_needed()
                card.hover(position={"x":30,"y":35})
                expect(card).to_have_attribute("data-micro-active","true")
                expect(page.locator('#main-navigation a[href="#platform"]')).to_have_attribute("aria-current","location")
                page.wait_for_function("Number(document.querySelector('.reading-progress span').dataset.progress)>0")
                page.locator("#about").evaluate("(el)=>el.scrollIntoView({block:'start',behavior:'instant'})")
                expect(page.locator('#main-navigation a[href="#about"]')).to_have_attribute("aria-current","location")
                footer=page.locator(".site-footer")
                footer.scroll_into_view_if_needed()
                footer.hover(position={"x":35,"y":35})
                expect(footer).to_have_attribute("data-micro-active","true")
                page.emulate_media(reduced_motion="reduce")
                expect(footer).not_to_have_attribute("data-micro-active","true")
                assert page.locator(".site-header .brand-mark").evaluate("(el)=>getComputedStyle(el).animationName")=="none"
                if not (dist / "videos" / "honeynet-hero.mp4").exists():
                    expect(page.locator("video")).to_have_count(0)
                # Real touch emulation with normal motion: no desktop-only pointer work or video probe.
                page.close()
                mobile=browser.new_context(viewport={"width":390,"height":844},is_mobile=True,has_touch=True,device_scale_factor=2,reduced_motion="no-preference")
                page=mobile.new_page()
                mobile_requests=[]
                page.on("request",lambda request: mobile_requests.append(request.url))
                page.goto(URL,wait_until="networkidle")
                expect(page.locator(".network-scene")).to_have_attribute("data-motion","static")
                page.get_by_role("button",name="Play sample session").tap()
                expect(page.locator(".network-scene")).to_have_attribute("data-motion","running")
                page.get_by_role("button",name="Pause sample session").tap()
                expect(page.locator(".network-scene")).to_have_attribute("data-playback","paused")
                assert page.evaluate("matchMedia('(pointer: coarse)').matches")
                assert page.evaluate("getComputedStyle(document.querySelector('.site-header')).backdropFilter")=="none"
                page.get_by_role("link",name="Try the demo",exact=True).tap()
                simulation=page.locator(".observation-simulator")
                simulation.get_by_role("button",name="Run simulation",exact=True).tap()
                expect(simulation).to_have_attribute("data-simulation-state","running")
                simulation.get_by_role("button",name="Show result",exact=True).tap()
                expect(simulation).to_have_attribute("data-simulation-state","complete")
                assert not page.locator("[data-micro-active=true]").count()
                assert not any("/videos/" in url or "/api/" in url or "/demo-api/" in url for url in mobile_requests), mobile_requests
                assert all(url.startswith(URL) for url in mobile_requests),mobile_requests
                assert page.evaluate("document.documentElement.scrollWidth <= innerWidth")
                mobile.close()
                browser.close()
        finally:
            process.terminate()
            process.wait(timeout=10)
    print("Public-only responsive, keyboard, synthetic demo and reduced-motion checks passed.")


if __name__ == "__main__":
    main()
